//! A signed index behind a server on the loopback interface, shared by the
//! tests of the check and of what reads its answer.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

mod fetch;
mod index;
mod task;

/// A release key of its own.
pub(crate) struct Signer(Ed25519KeyPair);

impl Signer {
	pub(crate) fn new() -> Self {
		let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate");
		Signer(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("key"))
	}

	pub(crate) fn key(&self) -> Vec<u8> {
		self.0.public_key().as_ref().to_vec()
	}

	pub(crate) fn sign(&self, body: &[u8]) -> Vec<u8> {
		self.0.sign(body).as_ref().to_vec()
	}

	/// The two files of `index`, as a server holds them.
	pub(crate) fn publish(&self, index: &Index) -> Vec<(String, Vec<u8>)> {
		let body = serde_json::to_vec(index).expect("index");
		let signature = self.sign(&body);
		vec![
			("/releases.json".to_string(), body),
			("/releases.json.sig".to_string(), signature),
		]
	}
}

/// An index made at `published` with these `(version, released, security)`
/// releases, the last one the latest.
pub(crate) fn sample(published: u64, releases: &[(&str, u64, bool)]) -> Index {
	Index {
		latest: releases.last().expect("a release").0.to_string(),
		date: "2026-09-21".to_string(),
		published,
		releases: releases
			.iter()
			.map(|(version, released, security)| Release {
				version: version.to_string(),
				date: "2026-09-21".to_string(),
				released: *released,
				security: *security,
				note: format!("note of {version}"),
			})
			.collect(),
	}
}

/// The files a fake server serves, by path, with their bytes.
type Files = Vec<(String, Vec<u8>)>;

/// Answers the files it is given, everything else with 404, and keeps the
/// head of each request.
pub(crate) struct Server {
	pub(crate) url: String,
	files: Arc<Mutex<Files>>,
	requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
	pub(crate) fn start(files: Vec<(String, Vec<u8>)>) -> Server {
		let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
		let url = format!(
			"http://{}/releases.json",
			listener.local_addr().expect("address")
		);
		let files = Arc::new(Mutex::new(files));
		let requests = Arc::new(Mutex::new(Vec::new()));
		let (held, seen) = (Arc::clone(&files), Arc::clone(&requests));
		std::thread::spawn(move || {
			for mut stream in listener.incoming().flatten() {
				let mut head = Vec::new();
				let mut buffer = [0u8; 1024];
				while !head.windows(4).any(|end| end == b"\r\n\r\n") {
					match stream.read(&mut buffer) {
						Ok(0) | Err(_) => break,
						Ok(read) => head.extend_from_slice(&buffer[..read]),
					}
				}
				let head = String::from_utf8_lossy(&head).into_owned();
				let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
				seen.lock().expect("requests").push(head);
				let found = held
					.lock()
					.expect("files")
					.iter()
					.find(|(name, _)| *name == path)
					.map(|(_, body)| body.clone());
				let (status, body) = match found {
					Some(body) => ("200 OK", body),
					None => ("404 Not Found", Vec::new()),
				};
				// A client that stops reading early closes under the write.
				let _ = write!(
					stream,
					"HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
					body.len()
				);
				let _ = stream.write_all(&body);
			}
		});
		Server {
			url,
			files,
			requests,
		}
	}

	pub(crate) fn serve(&self, files: Vec<(String, Vec<u8>)>) {
		*self.files.lock().expect("files") = files;
	}

	pub(crate) fn requests(&self) -> Vec<String> {
		self.requests.lock().expect("requests").clone()
	}
}
