//! The MIME types that recognized content can be, for the allow lists.

use crate::antispam::attachments::sniff::RealType;

const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

/// Every format the content's first bytes can establish.
const RECOGNIZED: [RealType; 21] = [
	RealType::Pdf,
	RealType::Png,
	RealType::Jpeg,
	RealType::Gif,
	RealType::Webp,
	RealType::Bmp,
	RealType::Tiff,
	RealType::Ico,
	RealType::Heif,
	RealType::Svg,
	RealType::Html,
	RealType::Pe,
	RealType::Elf,
	RealType::MachO,
	RealType::Lnk,
	RealType::Zip,
	RealType::Ooxml,
	RealType::Ole2,
	RealType::Rar,
	RealType::SevenZip,
	RealType::Iso,
];

/// Whether the MIME type `kind` is one the first bytes of a file establish,
/// so that content nothing recognizes cannot be of that type.
pub(super) fn is_recognizable(kind: &str) -> bool {
	RECOGNIZED.iter().any(|real| {
		mime_types(*real)
			.iter()
			.any(|known| known.eq_ignore_ascii_case(kind))
	})
}

/// The MIME types the content of a part can be. Empty where the content
/// does not establish a type (plain text, scripts, unknown bytes): the
/// declared type is then judged, and [`is_recognizable`] tells whether such
/// content can have it.
pub(super) fn mime_types(real: RealType) -> &'static [&'static str] {
	match real {
		RealType::Pdf => &["application/pdf"],
		RealType::Png => &["image/png"],
		RealType::Jpeg => &["image/jpeg"],
		RealType::Gif => &["image/gif"],
		RealType::Webp => &["image/webp"],
		RealType::Bmp => &["image/bmp", "image/x-ms-bmp"],
		RealType::Tiff => &["image/tiff"],
		RealType::Ico => &["image/x-icon", "image/vnd.microsoft.icon"],
		RealType::Heif => &["image/heif", "image/heic", "image/avif"],
		RealType::Svg => &["image/svg+xml"],
		RealType::Html => &["text/html"],
		RealType::Pe => &[
			"application/x-msdownload",
			"application/x-dosexec",
			"application/vnd.microsoft.portable-executable",
		],
		RealType::Elf => &[
			"application/x-elf",
			"application/x-executable",
			"application/x-sharedlib",
		],
		RealType::MachO => &["application/x-mach-binary"],
		RealType::Lnk => &["application/x-ms-shortcut"],
		RealType::Zip => &["application/zip"],
		RealType::Ooxml => &[DOCX, XLSX, PPTX, "application/zip"],
		RealType::Ole2 => &[
			"application/x-ole-storage",
			"application/msword",
			"application/vnd.ms-excel",
			"application/vnd.ms-powerpoint",
			"application/x-msi",
		],
		RealType::Rar => &["application/vnd.rar", "application/x-rar-compressed"],
		RealType::SevenZip => &["application/x-7z-compressed"],
		RealType::Iso => &["application/x-iso9660-image"],
		RealType::Script | RealType::Unknown => &[],
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_zip_archive_is_not_taken_for_an_office_document() {
		let types = mime_types(RealType::Zip);
		assert_eq!(types, ["application/zip"]);
		assert!(!types.contains(&DOCX));
		assert!(!types.contains(&XLSX));
		assert!(!types.contains(&PPTX));
	}
}
