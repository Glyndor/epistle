use super::{read, stubs::write_stub};

/// The text of shell function `name`: from its `name() {` line to the closing
/// brace in the first column.
fn function(script: &str, name: &str) -> String {
	let open = format!("{name}() {{");
	let mut lines = script.lines().skip_while(|line| *line != open);
	let mut text = vec![
		lines
			.next()
			.unwrap_or_else(|| panic!("{name} is not defined")),
	];
	text.extend(lines.take_while(|line| *line != "}"));
	text.push("}");
	text.join("\n")
}

#[test]
fn postinst_creates_only_a_missing_private_data_directory() {
	let postinst = read("debian/epistle.postinst");
	assert!(postinst.contains("if [ ! -e /var/lib/glyndor/epistle/data ] && [ ! -L /var/lib/glyndor/epistle/data ]; then\n\t\t\tepistle_make_account_dir /var/lib/glyndor/epistle/data\n\t\telse"),
        "postinst must create only a missing data directory, as the service account");
}

#[test]
fn postinst_preserves_existing_data_and_creates_missing_data_as_the_account() {
	use std::os::unix::fs::{PermissionsExt, symlink};
	use std::process::Command;
	for existing in ["missing", "directory", "file", "symlink"] {
		let dir = tempfile::tempdir().unwrap();
		let data = dir.path().join("data");
		match existing {
			"directory" => {
				std::fs::create_dir(&data).unwrap();
				std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o750)).unwrap();
			}
			"file" => std::fs::write(&data, "preserve").unwrap(),
			"symlink" => symlink(dir.path().join("absent"), &data).unwrap(),
			_ => {}
		}
		let bin = dir.path().join("bin");
		std::fs::create_dir(&bin).unwrap();
		// root must not create the directory itself: a stub `install` records
		// any call, and `runuser` runs the command as the stub sees it.
		let install = bin.join("install");
		write_stub(&install, "printf '%s\\n' \"$@\" > \"$INSTALL_LOG\"\nexit 1");
		let runuser = bin.join("runuser");
		write_stub(
			&runuser,
			"printf '%s\\n' \"$@\" > \"$RUNUSER_LOG\"\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nPATH=/usr/bin:/bin\nexport PATH\nexec \"$@\"",
		);
		let postinst = read("debian/epistle.postinst");
		// Every function of the postinst is defined, so the block below finds
		// the helper it calls under whatever name it has.
		let helpers = postinst
			.lines()
			.filter_map(|line| line.strip_suffix("() {"))
			.map(|name| function(&postinst, name))
			.collect::<Vec<_>>()
			.join("\n");
		let block: String = postinst
			.lines()
			.skip_while(|line| !line.contains("if [ ! -e /var/lib/glyndor/epistle/data ]"))
			.take_while(|line| line.trim() != "fi")
			.chain(std::iter::once("fi"))
			.collect::<Vec<_>>()
			.join("\n")
			.replace("/var/lib/glyndor/epistle/data", data.to_str().unwrap());
		let log = dir.path().join("install.log");
		let runuser_log = dir.path().join("runuser.log");
		let output = Command::new("/bin/sh")
			.args(["-c", &format!("{helpers}\n{block}")])
			.env("PATH", &bin)
			.env("INSTALL_LOG", &log)
			.env("RUNUSER_LOG", &runuser_log)
			.output()
			.unwrap();
		assert_eq!(
			output.status.code(),
			Some(0),
			"data provisioning must succeed"
		);
		assert!(
			!log.exists(),
			"{existing}: root must never create the data path with install"
		);
		if existing == "missing" {
			assert_eq!(
				std::fs::metadata(&data).unwrap().permissions().mode() & 0o777,
				0o700,
				"new data directories must be owner-only"
			);
			assert_eq!(
				std::fs::read_to_string(runuser_log).unwrap(),
				format!(
					"-u\nglyndor-epistle\n--\nmkdir\n-m\n0700\n--\n{}\n",
					data.display()
				),
				"the new data directory must be made by the service account"
			);
		} else {
			assert!(
				!runuser_log.exists(),
				"{existing}: postinst must never touch existing data paths"
			);
		}
	}
}
