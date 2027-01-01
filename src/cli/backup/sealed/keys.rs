//! The key pair of encrypted archives, the files that hold it, and the
//! wrapping of an archive key for it.

use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest;
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use super::key_guard as guard;
use super::stream::MAGIC;

/// The bytes of an archive key, and of each X25519 key.
pub(super) const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const MLKEM_PUBLIC_LEN: usize = 1184;
const MLKEM_SECRET_LEN: usize = 2400;
const MLKEM_CIPHERTEXT_LEN: usize = 1088;

/// The bytes of a wrapped archive key: the ephemeral public key, the ML-KEM
/// ciphertext and the sealed key.
pub(super) const WRAPPED_LEN: usize = KEY_LEN + MLKEM_CIPHERTEXT_LEN + KEY_LEN + TAG_LEN;

/// The bytes of a recipient's fingerprint.
pub(super) const FINGERPRINT_LEN: usize = 8;

/// The first line of each key file, so one is never taken for the other.
const RECIPIENT_LABEL: &str = "epistle-backup-recipient-v1";
const IDENTITY_LABEL: &str = "epistle-backup-identity-v1";

/// The bytes a key file may take beside its base64: the label, and the
/// comment and blank lines.
const KEY_FILE_SPARE: usize = 4096;

/// What the derivation of the wrapping key is bound to.
const WRAP_SALT: &[u8] = b"epistle backup archive key v1";

/// The public half: whoever holds it can write an archive, not read one.
pub(in crate::cli) struct Recipient {
	x25519: Vec<u8>,
	mlkem: Vec<u8>,
}

/// The private half, with the public one it belongs to.
pub(in crate::cli) struct Identity {
	seed: Zeroizing<Vec<u8>>,
	mlkem_secret: Zeroizing<Vec<u8>>,
	recipient: Recipient,
}

fn failed() -> io::Error {
	io::Error::other("a cryptographic operation on the archive key failed")
}

fn wrong_identity() -> io::Error {
	io::Error::other(
		"the archive key does not open with this identity: the header of the archive is damaged",
	)
}

fn hex(bytes: &[u8]) -> String {
	bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `KEY_LEN` bytes from the system generator.
pub(super) fn random_key() -> io::Result<Zeroizing<Vec<u8>>> {
	let mut key = Zeroizing::new(vec![0u8; KEY_LEN]);
	SystemRandom::new().fill(&mut key).map_err(|_| failed())?;
	Ok(key)
}

fn public_of(private: &PrivateKey) -> io::Result<Vec<u8>> {
	let public = private.compute_public_key().map_err(|_| failed())?;
	Ok(public.as_ref().to_vec())
}

fn agree(private: &PrivateKey, peer: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
	agreement::agree(
		private,
		UnparsedPublicKey::new(&X25519, peer),
		failed(),
		|secret| Ok(Zeroizing::new(secret.to_vec())),
	)
}

/// What the key and the nonce that seal an archive key are derived from.
///
/// Both halves are a requirement: an archive stays closed if either X25519 or
/// ML-KEM-768 falls. The two shared secrets are the input; both recipient
/// public keys, the ephemeral key and the ciphertext are the info.
#[derive(Clone, Copy)]
pub(super) struct WrapInputs<'a> {
	pub(super) x25519_secret: &'a [u8],
	pub(super) mlkem_secret: &'a [u8],
	pub(super) recipient_x25519: &'a [u8],
	pub(super) recipient_mlkem: &'a [u8],
	pub(super) ephemeral: &'a [u8],
	pub(super) ciphertext: &'a [u8],
}

/// The length of one HKDF output.
struct Length(usize);

impl hkdf::KeyType for Length {
	fn len(&self) -> usize {
		self.0
	}
}

impl WrapInputs<'_> {
	/// The wrapping key and its nonce, each expanded under its own label.
	pub(super) fn derive(&self) -> io::Result<(Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN])> {
		let secrets = Zeroizing::new([self.x25519_secret, self.mlkem_secret].concat());
		let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, WRAP_SALT).extract(&secrets);
		let expand = |label: &[u8], out: &mut [u8]| -> io::Result<()> {
			let info: [&[u8]; 5] = [
				label,
				self.recipient_x25519,
				self.recipient_mlkem,
				self.ephemeral,
				self.ciphertext,
			];
			prk.expand(&info, Length(out.len()))
				.and_then(|okm| okm.fill(out))
				.map_err(|_| failed())
		};
		let mut key = Zeroizing::new([0; KEY_LEN]);
		expand(b"wrap key", &mut key[..])?;
		let mut nonce = [0; NONCE_LEN];
		expand(b"wrap nonce", &mut nonce)?;
		Ok((key, nonce))
	}

	fn sealing_key(&self) -> io::Result<(LessSafeKey, Nonce)> {
		let (key, nonce) = self.derive()?;
		let key = UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| failed())?;
		Ok((LessSafeKey::new(key), Nonce::assume_unique_for_key(nonce)))
	}
}

/// What a wrapped key is authenticated with: the format and whom it is for.
fn wrap_aad(recipient: &Recipient) -> Vec<u8> {
	[&MAGIC[..], &recipient.fingerprint()].concat()
}

impl Recipient {
	/// What names this recipient in the header of an archive.
	pub(super) fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
		let mut context = digest::Context::new(&digest::SHA256);
		context.update(&self.x25519);
		context.update(&self.mlkem);
		let mut fingerprint = [0; FINGERPRINT_LEN];
		fingerprint.copy_from_slice(&context.finish().as_ref()[..FINGERPRINT_LEN]);
		fingerprint
	}

	/// Wrap `key` for this recipient: [`WRAPPED_LEN`] bytes. Each call uses a
	/// new ephemeral key and encapsulation, so neither the wrapping key nor
	/// its nonce, derived with it, comes back.
	pub(super) fn wrap(&self, key: &[u8]) -> io::Result<Vec<u8>> {
		let seed = random_key()?;
		let ephemeral = PrivateKey::from_private_key(&X25519, &seed).map_err(|_| failed())?;
		let ephemeral_public = public_of(&ephemeral)?;
		let shared = agree(&ephemeral, &self.x25519)?;
		let (ciphertext, secret) = EncapsulationKey::new(&ML_KEM_768, &self.mlkem)
			.map_err(|_| failed())?
			.encapsulate()
			.map_err(|_| failed())?;
		let (wrapping, nonce) = WrapInputs {
			x25519_secret: &shared,
			mlkem_secret: secret.as_ref(),
			recipient_x25519: &self.x25519,
			recipient_mlkem: &self.mlkem,
			ephemeral: &ephemeral_public,
			ciphertext: ciphertext.as_ref(),
		}
		.sealing_key()?;
		let mut sealed = Zeroizing::new(key.to_vec());
		wrapping
			.seal_in_place_append_tag(nonce, Aad::from(wrap_aad(self)), &mut *sealed)
			.map_err(|_| failed())?;
		Ok([&ephemeral_public[..], ciphertext.as_ref(), &sealed[..]].concat())
	}

	/// Read a recipient file.
	pub(in crate::cli) fn load(path: &Path) -> Result<Self, String> {
		let bytes = read_key_file(
			path,
			RECIPIENT_LABEL,
			"backup recipient (the .pub file of `epistle backup keygen`)",
			KEY_LEN + MLKEM_PUBLIC_LEN,
			guard::KeyFile::Recipient,
		)?;
		let (x25519, mlkem) = bytes.split_at(KEY_LEN);
		EncapsulationKey::new(&ML_KEM_768, mlkem)
			.map_err(|_| format!("{} holds an unusable ML-KEM key", path.display()))?;
		Ok(Self {
			x25519: x25519.to_vec(),
			mlkem: mlkem.to_vec(),
		})
	}
}

impl Identity {
	/// Refuse an archive whose header names another recipient.
	pub(super) fn check_fingerprint(&self, sealed_for: &[u8]) -> io::Result<()> {
		let own = self.recipient.fingerprint();
		if sealed_for == own {
			return Ok(());
		}
		Err(io::Error::other(format!(
			"the archive is sealed for another identity (fingerprint {}, this one is {})",
			hex(sealed_for),
			hex(&own)
		)))
	}

	/// Open a wrapped archive key of [`WRAPPED_LEN`] bytes.
	pub(super) fn unwrap_key(&self, wrapped: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
		if wrapped.len() != WRAPPED_LEN {
			return Err(wrong_identity());
		}
		let (ephemeral, rest) = wrapped.split_at(KEY_LEN);
		let (ciphertext, sealed) = rest.split_at(MLKEM_CIPHERTEXT_LEN);
		let private =
			PrivateKey::from_private_key(&X25519, &self.seed).map_err(|_| wrong_identity())?;
		let shared = agree(&private, ephemeral).map_err(|_| wrong_identity())?;
		let secret = DecapsulationKey::new(&ML_KEM_768, &self.mlkem_secret)
			.map_err(|_| wrong_identity())?
			.decapsulate(Ciphertext::from(ciphertext))
			.map_err(|_| wrong_identity())?;
		let (wrapping, nonce) = WrapInputs {
			x25519_secret: &shared,
			mlkem_secret: secret.as_ref(),
			recipient_x25519: &self.recipient.x25519,
			recipient_mlkem: &self.recipient.mlkem,
			ephemeral,
			ciphertext,
		}
		.sealing_key()?;
		let mut key = Zeroizing::new(sealed.to_vec());
		let len = wrapping
			.open_in_place(nonce, Aad::from(wrap_aad(&self.recipient)), &mut key)
			.map_err(|_| wrong_identity())?
			.len();
		key.truncate(len);
		Ok(key)
	}

	/// Read an identity file, refusing one that others may read.
	pub(in crate::cli) fn load(path: &Path) -> Result<Self, String> {
		let bytes = read_key_file(
			path,
			IDENTITY_LABEL,
			"backup identity (the private file of `epistle backup keygen`)",
			KEY_LEN + MLKEM_SECRET_LEN + MLKEM_PUBLIC_LEN,
			guard::KeyFile::Identity,
		)?;
		let (seed, rest) = bytes.split_at(KEY_LEN);
		let (mlkem_secret, mlkem_public) = rest.split_at(MLKEM_SECRET_LEN);
		let x25519 = PrivateKey::from_private_key(&X25519, seed)
			.map_err(|_| failed())
			.and_then(|private| public_of(&private))
			.map_err(|_| format!("{} holds an unusable X25519 key", path.display()))?;
		check_mlkem_pair(path, mlkem_secret, mlkem_public)?;
		Ok(Self {
			seed: Zeroizing::new(seed.to_vec()),
			mlkem_secret: Zeroizing::new(mlkem_secret.to_vec()),
			recipient: Recipient {
				x25519,
				mlkem: mlkem_public.to_vec(),
			},
		})
	}
}

/// Refuse an identity whose stored ML-KEM public key is not the one of its
/// secret key: what is sealed for the one has to open with the other.
fn check_mlkem_pair(path: &Path, secret: &[u8], public: &[u8]) -> Result<(), String> {
	let unusable = || format!("{} holds an unusable ML-KEM key", path.display());
	let (ciphertext, sent) = EncapsulationKey::new(&ML_KEM_768, public)
		.map_err(|_| unusable())?
		.encapsulate()
		.map_err(|_| unusable())?;
	let received = DecapsulationKey::new(&ML_KEM_768, secret)
		.map_err(|_| unusable())?
		.decapsulate(Ciphertext::from(ciphertext.as_ref()))
		.map_err(|_| unusable())?;
	if sent.as_ref() != received.as_ref() {
		return Err(format!(
			"{}: the ML-KEM public key is not the one of its secret key",
			path.display()
		));
	}
	Ok(())
}

/// The bytes of a key file: comment and blank lines aside, the label line and
/// one line of base64 that decodes to `len` bytes. Only a regular file is
/// read, and no more of it than a key file of that length takes.
fn read_key_file(
	path: &Path,
	label: &str,
	what: &str,
	len: usize,
	kind: guard::KeyFile,
) -> Result<Zeroizing<Vec<u8>>, String> {
	let reading = |error: io::Error| format!("reading {}: {error}", path.display());
	let refused = || format!("{} is not a {what}", path.display());
	// Opened without waiting, since opening a pipe waits for a writer, and
	// then asked of the handle, so what is checked is what is read.
	let file = std::fs::OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NONBLOCK)
		.open(path)
		.map_err(reading)?;
	let metadata = file.metadata().map_err(reading)?;
	if !metadata.is_file() {
		return Err(refused());
	}
	let holder = guard::Holder::of_path(path)?;
	guard::check(
		kind,
		path,
		guard::Facts::of(&metadata),
		&holder,
		guard::Trust::Operator(guard::own_uid()),
	)?;
	let limit = len.div_ceil(3) * 4 + KEY_FILE_SPARE;
	// Room for all that is read, so the key is not left behind by a buffer
	// that grows.
	let mut text = Zeroizing::new(String::with_capacity(limit + 64));
	file.take(limit as u64 + 1)
		.read_to_string(&mut text)
		.map_err(reading)?;
	if text.len() > limit {
		return Err(refused());
	}
	let mut lines = text
		.lines()
		.map(str::trim)
		.filter(|line| !line.is_empty() && !line.starts_with('#'));
	if lines.next() != Some(label) {
		return Err(refused());
	}
	let encoded = lines.next().ok_or_else(refused)?;
	let bytes = Zeroizing::new(STANDARD.decode(encoded).map_err(|_| refused())?);
	if bytes.len() != len || lines.next().is_some() {
		return Err(refused());
	}
	Ok(bytes)
}

/// A new pair, as the text of the identity file and of the recipient file,
/// with the fingerprint of the recipient.
fn generate() -> io::Result<(Zeroizing<String>, String, String)> {
	let seed = random_key()?;
	let private = PrivateKey::from_private_key(&X25519, &seed).map_err(|_| failed())?;
	let x25519 = public_of(&private)?;
	let decapsulation = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| failed())?;
	let secret = decapsulation.key_bytes().map_err(|_| failed())?;
	let public = decapsulation
		.encapsulation_key()
		.map_err(|_| failed())?
		.key_bytes()
		.map_err(|_| failed())?;
	let identity = Zeroizing::new([&seed[..], secret.as_ref(), public.as_ref()].concat());
	let identity = Zeroizing::new(format!(
		"# Private. Keep it off the server: it reads every archive made for it, and if it is lost none can be restored.\n{IDENTITY_LABEL}\n{}\n",
		Zeroizing::new(STANDARD.encode(identity.as_slice())).as_str()
	));
	let recipient = Recipient {
		x25519,
		mlkem: public.as_ref().to_vec(),
	};
	let fingerprint = hex(&recipient.fingerprint());
	let recipient = [&recipient.x25519[..], &recipient.mlkem].concat();
	let recipient = format!("{RECIPIENT_LABEL}\n{}\n", STANDARD.encode(recipient));
	Ok((identity, recipient, fingerprint))
}

/// Create `path`, which must not exist, with exactly `mode` and write `bytes`
/// to it. Looking for the file and creating it are one step, so a file or a
/// link that appears meanwhile is never written over. A file created here is
/// removed again when writing it fails; when it does not, its handle is
/// returned, which [`remove_created`] takes.
pub(super) fn create_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<std::fs::File> {
	let parent = path
		.parent()
		.filter(|parent| !parent.as_os_str().is_empty())
		.unwrap_or(Path::new("."));
	let mut file = std::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)?;
	let written = file
		.write_all(bytes)
		.and_then(|()| file.set_permissions(std::fs::Permissions::from_mode(mode)))
		.and_then(|()| file.sync_all())
		.and_then(|()| std::fs::File::open(parent))
		.and_then(|directory| directory.sync_all());
	match written {
		Ok(()) => Ok(file),
		Err(error) => {
			remove_created(path, &file);
			Err(error)
		}
	}
}

/// Remove `path` only while it is still the file behind `created`: whatever
/// has taken its place since belongs to somebody else.
pub(super) fn remove_created(path: &Path, created: &std::fs::File) {
	let same = match (created.metadata(), std::fs::symlink_metadata(path)) {
		(Ok(ours), Ok(there)) => ours.dev() == there.dev() && ours.ino() == there.ino(),
		_ => false,
	};
	if same {
		let _ = std::fs::remove_file(path);
	}
}

/// `epistle backup keygen`: write the identity to `out`, readable by its owner
/// only, and the recipient to `out` with `.pub` added. Neither is printed, and
/// an existing file is refused. The recipient is written first. A run that is
/// killed half way can leave it alone, or a file partly written; the next run
/// refuses them until they are removed by hand.
pub(in crate::cli) fn keygen(out: &Path, json: bool, status: &mut impl Write) -> ExitCode {
	let mut public = out.as_os_str().to_owned();
	public.push(".pub");
	let public = PathBuf::from(public);
	let (identity, recipient, fingerprint) = match generate() {
		Ok(pair) => pair,
		Err(error) => {
			crate::cli::style::error(error);
			return ExitCode::FAILURE;
		}
	};
	let written = create_file(&public, recipient.as_bytes(), 0o644)
		.map_err(|error| (public.as_path(), error))
		.and_then(|recipient_file| {
			create_file(out, identity.as_bytes(), 0o600).map_err(|error| {
				// Half a pair is of no use, and it would refuse the next run.
				remove_created(&public, &recipient_file);
				(out, error)
			})
		});
	if let Err((path, error)) = written {
		if error.kind() == io::ErrorKind::AlreadyExists {
			crate::cli::style::error(format_args!(
				"{} already exists, refusing to overwrite",
				path.display()
			));
		} else {
			crate::cli::style::error(format_args!("writing {}: {error}", path.display()));
		}
		return ExitCode::FAILURE;
	}
	if json {
		return crate::cli::json_out::print(
			status,
			&serde_json::json!({
				"result": "saved", "action": "backup-keygen",
				"identity": out.display().to_string(),
				"recipient": public.display().to_string(),
				"fingerprint": fingerprint,
			}),
		);
	}
	let _ = writeln!(
		status,
		"wrote the identity to {} (mode 0600) and the recipient to {} (fingerprint {fingerprint}); move the identity off this server and keep a copy of it: without it no archive made for it can be restored",
		out.display(),
		public.display()
	);
	ExitCode::SUCCESS
}
