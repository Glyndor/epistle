//! Where the secrets of a configuration document are.

use toml_edit::{DocumentMut, Item, TableLike, Value};

/// Whether a setting holds a secret or names a file that does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotKind {
	/// The value is the secret.
	Value,
	/// The value is the path of a file whose content is the secret.
	File,
}

/// One secret setting present in a document.
pub(crate) struct Slot<'a> {
	/// The setting, as `transport[0].password`.
	pub(crate) name: &'a str,
	/// Whether it is a value or a file.
	pub(crate) kind: SlotKind,
}

/// The secret keys of one table of the configuration.
struct Entry {
	tables: &'static [&'static str],
	values: &'static [&'static str],
	files: &'static [&'static str],
}

/// Every secret that acts on another system or signs for this one. The keys
/// of `[storage]` and of the tenants are not here: they are what seals.
const SETTINGS: &[Entry] = &[
	Entry {
		tables: &[],
		values: &["srs_secret"],
		files: &[],
	},
	Entry {
		tables: &["srs_domain"],
		values: &["secret", "previous_secret"],
		files: &[],
	},
	Entry {
		tables: &["transport"],
		values: &["password"],
		files: &[],
	},
	Entry {
		tables: &["dns"],
		values: &["token", "access_key", "secret_key", "consumer_key"],
		files: &["token_file", "credentials_file"],
	},
	Entry {
		tables: &["webhook"],
		values: &["secret"],
		files: &[],
	},
	Entry {
		tables: &["tenant", "webhook"],
		values: &["secret"],
		files: &[],
	},
	Entry {
		tables: &["ldap"],
		values: &["bind_password"],
		files: &[],
	},
	Entry {
		tables: &["oauth"],
		values: &["signing_key"],
		files: &["signing_key_file"],
	},
	Entry {
		tables: &["database"],
		values: &["url"],
		files: &["password_file"],
	},
	Entry {
		tables: &["storage", "blobs"],
		values: &[],
		files: &["secret_access_key_file"],
	},
];

/// Whether the text of the value `name` is a secret at all: a database URL is
/// one only when it carries a password, before the host or in the `password`
/// query parameter the driver reads. Text that does not parse as a URL counts
/// when it names a password.
pub(crate) fn carries_secret(name: &str, text: &str) -> bool {
	if name == "database.url" {
		return match url::Url::parse(text) {
			Ok(url) => {
				url.password().is_some() || url.query_pairs().any(|(key, _)| key == "password")
			}
			Err(_) => text.contains("password"),
		};
	}
	!text.is_empty()
}

/// Put `text` in place of `value`, keeping the comments and spacing around it.
pub(crate) fn replace(value: &mut Value, text: String) {
	let decor = value.decor().clone();
	*value = Value::from(text);
	*value.decor_mut() = decor;
}

/// Call `found` with every secret setting `document` sets to a string.
pub(crate) fn visit(document: &mut DocumentMut, found: &mut dyn FnMut(Slot<'_>, &mut Value)) {
	for entry in SETTINGS {
		descend(document.as_table_mut(), entry.tables, "", entry, found);
	}
}

fn descend(
	table: &mut dyn TableLike,
	rest: &[&str],
	prefix: &str,
	entry: &Entry,
	found: &mut dyn FnMut(Slot<'_>, &mut Value),
) {
	let Some((head, tail)) = rest.split_first() else {
		for (keys, kind) in [
			(entry.values, SlotKind::Value),
			(entry.files, SlotKind::File),
		] {
			for key in keys {
				let Some(value) = table.get_mut(key).and_then(Item::as_value_mut) else {
					continue;
				};
				if value.is_str() {
					let name = format!("{prefix}{key}");
					found(Slot { name: &name, kind }, value);
				}
			}
		}
		return;
	};
	let Some(item) = table.get_mut(head) else {
		return;
	};
	let many = item.is_array_of_tables() || item.is_array();
	let children: Vec<&mut dyn TableLike> = match item {
		Item::Table(child) => vec![child],
		Item::ArrayOfTables(children) => children
			.iter_mut()
			.map(|child| child as &mut dyn TableLike)
			.collect(),
		Item::Value(Value::InlineTable(child)) => vec![child],
		Item::Value(Value::Array(children)) => children
			.iter_mut()
			.filter_map(Value::as_inline_table_mut)
			.map(|child| child as &mut dyn TableLike)
			.collect(),
		_ => Vec::new(),
	};
	for (index, child) in children.into_iter().enumerate() {
		let prefix = if many {
			format!("{prefix}{head}[{index}].")
		} else {
			format!("{prefix}{head}.")
		};
		descend(child, tail, &prefix, entry, found);
	}
}
