//! What is checked again once a run is under way, and what is never written
//! in the clear.

use std::os::unix::fs::symlink;

use super::super::rewrite::{AFTER_PREFLIGHT, BEFORE_RENAME, BEFORE_REPLACE};
use super::*;

/// What a test does to the files in the middle of a run.
type Hook = fn(&Path);

/// Point the token link of the configuration at `config` to `name`.
fn retarget(config: &Path, name: &str) {
	let directory = config.parent().expect("directory");
	std::fs::remove_file(directory.join("dns.token")).expect("remove");
	symlink(directory.join(name), directory.join("dns.token")).expect("symlink");
}

#[test]
fn protected_target_rechecked_after_preflight() {
	let cases: [(&str, &str, Hook); 3] = [
		("new.key", "the storage key", |c| retarget(c, "new.key")),
		("server.key", "a retired storage key", |c| {
			retarget(c, "server.key")
		}),
		("tenant.key", "a tenant key", |c| retarget(c, "tenant.key")),
	];
	for (name, role, hook) in cases {
		let fx = Fx::new();
		private(
			&fx.path("tenant.key"),
			&crate::storage::generate_key_base64().expect("csprng"),
		);
		private(&fx.path("real.token"), "dns-token-value\n");
		std::fs::remove_file(fx.path("dns.token")).expect("remove");
		symlink(fx.path("real.token"), fx.path("dns.token")).expect("symlink");
		let storage = format!(
			"{}retired_key_files = [{:?}]\n\
			 [[tenant]]\nname = \"acme\"\ndomains = [\"example.org\"]\n\
			 encryption_key_file = {:?}\n",
			fx.storage("new.key"),
			fx.path("server.key"),
			fx.path("tenant.key")
		);
		fx.write("hook-value", &fx.path("dns.token"), &storage);
		let before = std::fs::read(fx.path(name)).expect("key");
		AFTER_PREFLIGHT.set(Some(hook));

		let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err(name);

		assert!(
			error.starts_with(&format!("dns.token_file names {role},")),
			"{name}: {error}"
		);
		assert_eq!(std::fs::read(fx.path(name)).expect("key"), before, "{name}");
	}
}

fn seal_under_server_key(fx: &Fx, plain: &str) -> String {
	let crypto = MessageCrypto::from_full_config(&fx.config()).expect("keys");
	sealed::seal(&crypto, plain).expect("seal")
}

/// A configuration with two token files: `good.token`, which unsealing would
/// write, ahead of `dns.token`, which holds `plain` sealed.
fn two_tokens(fx: &Fx, plain: &str) -> [String; 3] {
	let good = seal_under_server_key(fx, "good-token");
	let bad = seal_under_server_key(fx, plain);
	private(&fx.path("good.token"), &good);
	private(&fx.path("dns.token"), &bad);
	let mut text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n{}",
		fx.path("data"),
		fx.storage("server.key")
	);
	for (zone, file) in [("example.org", "good.token"), ("example.net", "dns.token")] {
		text.push_str(&format!(
			"[[dns]]\nprovider = \"cloudflare\"\nzone = \"{zone}\"\ntoken_file = {:?}\n",
			fx.path(file)
		));
	}
	private(&fx.config_path(), &text);
	[text, good, bad]
}

/// Unsealing is refused, dry or not, naming `setting` and no value, and the
/// files of `two_tokens` or `Fx` stay as they are.
fn unseal_is_refused(fx: &Fx, setting: &str) {
	let files = ["mail.toml", "dns.token", "good.token"];
	let read = || files.map(|name| std::fs::read_to_string(fx.path(name)).ok());
	let before = read();
	for dry_run in [true, false] {
		let error = rewrite(&fx.config_path(), Mode::Unseal, dry_run).expect_err("unsealed");
		assert!(
			error.starts_with(&format!("{setting} cannot be represented")),
			"{error}"
		);
		assert!(!error.contains("literal-secret"), "{error}");
		assert_eq!(read(), before);
	}
}

#[test]
fn unseal_refuses_reserved_prefix() {
	let fx = Fx::new();
	let held = seal_under_server_key(&fx, "enc:v1:literal-secret");
	fx.write(&held, &fx.path("dns.token"), &fx.storage("server.key"));
	unseal_is_refused(&fx, "webhook.secret");

	let fx = Fx::new();
	two_tokens(&fx, "enc:v1:literal-secret");
	unseal_is_refused(&fx, "dns[1].token_file");
}

#[test]
fn unseal_refuses_trimmed_plaintext() {
	for plain in [" literal-secret ", " \n "] {
		let fx = Fx::new();
		two_tokens(&fx, plain);
		unseal_is_refused(&fx, "dns[1].token_file");
	}
}

fn fifo(path: &Path) {
	use std::os::unix::ffi::OsStrExt;
	let name = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("path");
	assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
}

#[test]
fn unseal_rejects_nonregular_configuration() {
	for linked in [false, true] {
		let fx = Fx::new();
		std::fs::remove_file(fx.config_path()).expect("remove");
		if linked {
			fifo(&fx.path("fifo"));
			symlink(fx.path("fifo"), fx.config_path()).expect("symlink");
		} else {
			fifo(&fx.config_path());
		}

		let error = rewrite(&fx.config_path(), Mode::Unseal, false).expect_err("read");

		assert!(error.contains("not a regular file"), "{error}");
		crate::cli::service::lock::acquire(&fx.config_path()).expect("the lock is free");
	}
}

#[test]
fn configuration_reread_is_bounded() {
	let cases: [(&str, Hook); 2] = [
		("not a regular file", |config| {
			std::fs::remove_file(config).expect("remove");
			fifo(config);
		}),
		("larger than", |config| {
			private(config, &"#".repeat(4 * 1024 * 1024 + 1));
		}),
	];
	for (reason, hook) in cases {
		let fx = Fx::new();
		AFTER_PREFLIGHT.set(Some(hook));

		let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err(reason);

		assert!(error.contains(reason), "{error}");
		assert_eq!(fx.token(), "dns-token-value\n");
	}
}

const LIMIT: usize = 4 * 1024 * 1024;

/// Pad the configuration of `fx` with a comment to exactly `size` bytes.
fn pad(fx: &Fx, size: usize) -> String {
	let mut text = fx.text();
	text.push('#');
	text.push_str(&"x".repeat(size - text.len()));
	private(&fx.config_path(), &text);
	text
}

#[test]
fn sealing_refuses_configuration_growth_past_loader_limit() {
	let fx = Fx::new();
	let before = pad(&fx, LIMIT - 1);
	for dry_run in [true, false] {
		let error = rewrite(&fx.config_path(), Mode::Seal, dry_run).expect_err("grown");
		assert!(error.contains("would be larger than"), "{error}");
		assert_eq!(fx.text(), before);
		assert_eq!(fx.token(), "dns-token-value\n");
	}
}

#[test]
fn init_sealing_respects_configuration_size_limit() {
	let fx = Fx::new();
	let before = pad(&fx, LIMIT - 1);

	let error = seal_written(&fx.config_path(), None).expect_err("grown");

	assert!(error.contains("would be larger than"), "{error}");
	assert_eq!(fx.text(), before);
}

#[test]
fn a_configuration_sealed_to_the_loader_limit_loads() {
	let fx = Fx::new();
	let plain = fx.text();
	seal_written(&fx.config_path(), None).expect("seal");
	let growth = fx.text().len() - plain.len();
	private(&fx.config_path(), &plain);
	pad(&fx, LIMIT - growth);

	seal_written(&fx.config_path(), None).expect("seal at the limit");

	assert_eq!(fx.text().len(), LIMIT);
	assert_eq!(fx.hook(), "hook-value");
}

/// No staged copy is left beside the files of `fx`.
fn no_staged_copy(fx: &Fx) {
	let entries = std::fs::read_dir(fx.dir.path()).expect("directory");
	for entry in entries {
		let name = entry.expect("entry").file_name();
		assert!(!name.to_string_lossy().starts_with(".service."), "{name:?}");
	}
}

#[test]
fn unsealing_refuses_concurrent_permission_change() {
	let fx = Fx::new();
	let held = seal_under_server_key(&fx, "dns-token-value");
	private(&fx.path("dns.token"), &held);
	BEFORE_REPLACE.set(Some(|path| {
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
	}));

	let error = rewrite(&fx.config_path(), Mode::Unseal, false).expect_err("written");

	assert!(error.contains("changed while editing"), "{error}");
	assert_eq!(fx.token(), held);
	no_staged_copy(&fx);
}

#[test]
fn sealing_refuses_concurrent_hard_link() {
	for retired in [false, true] {
		let fx = Fx::new();
		if retired {
			let held = seal_under_server_key(&fx, "dns-token-value");
			private(&fx.path("dns.token"), &held);
			let storage = format!(
				"{}retired_key_files = [{:?}]\n",
				fx.storage("new.key"),
				fx.path("server.key")
			);
			fx.write("hook-value", &fx.path("dns.token"), &storage);
		}
		let before = (fx.text(), fx.token());
		BEFORE_RENAME.set(Some(|path| {
			std::fs::hard_link(path, path.with_file_name("alias")).expect("link");
		}));

		let error = rewrite(&fx.config_path(), Mode::Seal, false).expect_err("written");

		assert!(error.contains("changed while editing"), "{error}");
		assert_eq!((fx.text(), fx.token()), before);
		let alias = std::fs::read_to_string(fx.path("alias")).expect("alias");
		assert_eq!(alias, before.1);
		no_staged_copy(&fx);
	}
}
