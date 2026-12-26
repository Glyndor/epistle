//! One read buffer serves every frame of a file body.

use super::*;

#[tokio::test]
async fn the_read_buffer_is_the_same_for_every_frame() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("body.bin");
	std::fs::write(&path, vec![5u8; 3 * CHUNK]).expect("write");
	let file = File::open(&path).await.expect("open");
	let mut chunks = FileChunks::new(file, (3 * CHUNK) as u64);
	let buffer = chunks.buf.as_ptr();
	let mut received = 0;
	while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut chunks).poll_next(cx)).await {
		let frame = frame.expect("frame");
		assert_eq!(
			chunks.buf.as_ptr(),
			buffer,
			"a frame was read into a new buffer"
		);
		assert!(
			frame.iter().all(|&octet| octet == 5),
			"the octets sent are not the file's"
		);
		received += frame.len();
	}
	assert_eq!(received, 3 * CHUNK);
}

/// Read every frame of a body of `length` octets from a file of `contents`,
/// and return the length of each frame, with the octets of all of them.
async fn frames(contents: &[u8], length: u64) -> (Vec<usize>, Vec<u8>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("body.bin");
	std::fs::write(&path, contents).expect("write");
	let file = File::open(&path).await.expect("open");
	let mut chunks = FileChunks::new(file, length);
	let mut lengths = Vec::new();
	let mut octets = Vec::new();
	while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut chunks).poll_next(cx)).await {
		let frame = frame.expect("no error: the body ends where the file does");
		lengths.push(frame.len());
		octets.extend_from_slice(&frame);
	}
	(lengths, octets)
}

#[tokio::test]
async fn a_body_shorter_than_its_file_sends_the_declared_octets_and_no_more() {
	let contents: Vec<u8> = (0..100u8).collect();
	let (lengths, octets) = frames(&contents, 10).await;
	assert_eq!(lengths, vec![10]);
	assert_eq!(octets, contents[..10]);
}

#[tokio::test]
async fn a_file_truncated_below_its_declared_length_ends_the_body_without_padding() {
	let contents: Vec<u8> = (0..10u8).collect();
	let (lengths, octets) = frames(&contents, 100).await;
	assert_eq!(lengths, vec![10]);
	assert_eq!(octets, contents);
}

#[tokio::test]
async fn an_empty_body_has_no_frame_and_a_chunk_plus_one_is_split_at_the_chunk() {
	let (lengths, octets) = frames(&[], 0).await;
	assert!(lengths.is_empty(), "no frame for a body of length 0");
	assert!(octets.is_empty());
	let contents = vec![7u8; CHUNK + 1];
	let (lengths, octets) = frames(&contents, (CHUNK + 1) as u64).await;
	assert_eq!(lengths, vec![CHUNK, 1]);
	assert_eq!(octets, contents);
}
