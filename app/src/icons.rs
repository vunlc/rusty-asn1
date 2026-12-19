// Every SVG the app can show, embedded in the binary.
macro_rules! svg_table {
    ($(( $set:literal, $name:literal, $path:literal )),* $(,)?) => {
        const TABLE: &[(&str, &str, &[u8])] = &[
            $(($set, $name, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../assets/", $path)) as &[u8])),*
        ];
    };
}

svg_table! {
    ("ui", "add-child", "icons/ui/add-child.svg"),
    ("ui", "calendar", "icons/ui/calendar.svg"),
    ("ui", "chain-broken", "icons/ui/chain-broken.svg"),
    ("ui", "chain", "icons/ui/chain.svg"),
    ("ui", "check", "icons/ui/check.svg"),
    ("ui", "chevron-down", "icons/ui/chevron-down.svg"),
    ("ui", "chevron-right", "icons/ui/chevron-right.svg"),
    ("ui", "clock", "icons/ui/clock.svg"),
    ("ui", "close", "icons/ui/close.svg"),
    ("ui", "code-sign", "icons/ui/code-sign.svg"),
    ("ui", "collapse-all", "icons/ui/collapse-all.svg"),
    ("ui", "command", "icons/ui/command.svg"),
    ("ui", "compare", "icons/ui/compare.svg"),
    ("ui", "convert", "icons/ui/convert.svg"),
    ("ui", "copy", "icons/ui/copy.svg"),
    ("ui", "cut", "icons/ui/cut.svg"),
    ("ui", "delete", "icons/ui/delete.svg"),
    ("ui", "drop-file", "icons/ui/drop-file.svg"),
    ("ui", "edit", "icons/ui/edit.svg"),
    ("ui", "error", "icons/ui/error.svg"),
    ("ui", "expand-all", "icons/ui/expand-all.svg"),
    ("ui", "export", "icons/ui/export.svg"),
    ("ui", "external-link", "icons/ui/external-link.svg"),
    ("ui", "eye", "icons/ui/eye.svg"),
    ("ui", "fetch-online", "icons/ui/fetch-online.svg"),
    ("ui", "filter", "icons/ui/filter.svg"),
    ("ui", "fingerprint-id", "icons/ui/fingerprint-id.svg"),
    ("ui", "generate-key", "icons/ui/generate-key.svg"),
    ("ui", "hash", "icons/ui/hash.svg"),
    ("ui", "hex-view", "icons/ui/hex-view.svg"),
    ("ui", "import", "icons/ui/import.svg"),
    ("ui", "info", "icons/ui/info.svg"),
    ("ui", "insert-after", "icons/ui/insert-after.svg"),
    ("ui", "insert-before", "icons/ui/insert-before.svg"),
    ("ui", "lock", "icons/ui/lock.svg"),
    ("ui", "mail", "icons/ui/mail.svg"),
    ("ui", "minus", "icons/ui/minus.svg"),
    ("ui", "more", "icons/ui/more.svg"),
    ("ui", "nav-certificates", "icons/ui/nav-certificates.svg"),
    ("ui", "nav-crls", "icons/ui/nav-crls.svg"),
    ("ui", "nav-keys", "icons/ui/nav-keys.svg"),
    ("ui", "nav-requests", "icons/ui/nav-requests.svg"),
    ("ui", "nav-templates", "icons/ui/nav-templates.svg"),
    ("ui", "nav-tools", "icons/ui/nav-tools.svg"),
    ("ui", "nav-validate", "icons/ui/nav-validate.svg"),
    ("ui", "nav-workbench", "icons/ui/nav-workbench.svg"),
    ("ui", "new-file", "icons/ui/new-file.svg"),
    ("ui", "oid-dictionary", "icons/ui/oid-dictionary.svg"),
    ("ui", "open", "icons/ui/open.svg"),
    ("ui", "parse-nested", "icons/ui/parse-nested.svg"),
    ("ui", "paste", "icons/ui/paste.svg"),
    ("ui", "pin", "icons/ui/pin.svg"),
    ("ui", "plus", "icons/ui/plus.svg"),
    ("ui", "recent", "icons/ui/recent.svg"),
    ("ui", "redo", "icons/ui/redo.svg"),
    ("ui", "refresh", "icons/ui/refresh.svg"),
    ("ui", "renew", "icons/ui/renew.svg"),
    ("ui", "revoke", "icons/ui/revoke.svg"),
    ("ui", "samples", "icons/ui/samples.svg"),
    ("ui", "save-as", "icons/ui/save-as.svg"),
    ("ui", "save", "icons/ui/save.svg"),
    ("ui", "schema-modules", "icons/ui/schema-modules.svg"),
    ("ui", "search", "icons/ui/search.svg"),
    ("ui", "server", "icons/ui/server.svg"),
    ("ui", "settings", "icons/ui/settings.svg"),
    ("ui", "sidebar", "icons/ui/sidebar.svg"),
    ("ui", "sign", "icons/ui/sign.svg"),
    ("ui", "sort", "icons/ui/sort.svg"),
    ("ui", "subject", "icons/ui/subject.svg"),
    ("ui", "text-dump", "icons/ui/text-dump.svg"),
    ("ui", "theme-dark", "icons/ui/theme-dark.svg"),
    ("ui", "theme-light", "icons/ui/theme-light.svg"),
    ("ui", "trust-anchor", "icons/ui/trust-anchor.svg"),
    ("ui", "undo", "icons/ui/undo.svg"),
    ("ui", "unlock", "icons/ui/unlock.svg"),
    ("ui", "warning", "icons/ui/warning.svg"),
    ("entity", "asn1-document", "icons/entity/asn1-document.svg"),
    ("entity", "cert-end-entity", "icons/entity/cert-end-entity.svg"),
    ("entity", "cert-intermediate-ca", "icons/entity/cert-intermediate-ca.svg"),
    ("entity", "cert-root-ca", "icons/entity/cert-root-ca.svg"),
    ("entity", "cert-self-signed", "icons/entity/cert-self-signed.svg"),
    ("entity", "crl", "icons/entity/crl.svg"),
    ("entity", "csr", "icons/entity/csr.svg"),
    ("entity", "key-private", "icons/entity/key-private.svg"),
    ("entity", "key-public", "icons/entity/key-public.svg"),
    ("entity", "pkcs12-bundle", "icons/entity/pkcs12-bundle.svg"),
    ("entity", "template", "icons/entity/template.svg"),
    ("node", "application", "icons/node/application.svg"),
    ("node", "bit-string", "icons/node/bit-string.svg"),
    ("node", "boolean", "icons/node/boolean.svg"),
    ("node", "context", "icons/node/context.svg"),
    ("node", "encapsulated", "icons/node/encapsulated.svg"),
    ("node", "enumerated", "icons/node/enumerated.svg"),
    ("node", "integer", "icons/node/integer.svg"),
    ("node", "malformed", "icons/node/malformed.svg"),
    ("node", "null", "icons/node/null.svg"),
    ("node", "octet-string", "icons/node/octet-string.svg"),
    ("node", "oid", "icons/node/oid.svg"),
    ("node", "private", "icons/node/private.svg"),
    ("node", "real", "icons/node/real.svg"),
    ("node", "sequence", "icons/node/sequence.svg"),
    ("node", "set", "icons/node/set.svg"),
    ("node", "string", "icons/node/string.svg"),
    ("node", "time", "icons/node/time.svg"),
    ("node", "unknown", "icons/node/unknown.svg"),
    ("status", "expired", "icons/status/expired.svg"),
    ("status", "info", "icons/status/info.svg"),
    ("status", "invalid", "icons/status/invalid.svg"),
    ("status", "not-yet-valid", "icons/status/not-yet-valid.svg"),
    ("status", "pending", "icons/status/pending.svg"),
    ("status", "revoked", "icons/status/revoked.svg"),
    ("status", "trusted", "icons/status/trusted.svg"),
    ("status", "unsupported", "icons/status/unsupported.svg"),
    ("status", "untrusted", "icons/status/untrusted.svg"),
    ("status", "valid", "icons/status/valid.svg"),
    ("status", "warning", "icons/status/warning.svg"),
    ("illustration", "empty-workbench", "illustrations/empty-workbench.svg"),
    ("illustration", "empty-workspace", "illustrations/empty-workspace.svg"),
    ("illustration", "no-results", "illustrations/no-results.svg"),
    ("illustration", "validate-fail", "illustrations/validate-fail.svg"),
    ("illustration", "validate-pass", "illustrations/validate-pass.svg"),
    ("illustration", "validate-ready", "illustrations/validate-ready.svg"),
    ("illustration", "welcome", "illustrations/welcome.svg"),
    ("brand", "logo-mark", "brand/logo-mark.svg"),
}

use asn1_core::tag::NodeFamily;
use egui::{ImageSource, load::Bytes};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

fn lookup(set: &str, name: &str) -> Option<&'static [u8]> {
    TABLE
        .iter()
        .find(|(s, n, _)| *s == set && *n == name)
        .map(|(_, _, b)| *b)
}

/// Every embedded SVG as `(set, name, bytes)`.
pub fn all() -> impl Iterator<Item = (&'static str, &'static str, &'static [u8])> {
    TABLE.iter().copied()
}

fn rgb_hex(c: egui::Color32) -> String {
    format!("{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

type Cache = Mutex<HashMap<(String, String, String), Arc<[u8]>>>;

/// A `currentColor` icon with the theme foreground substituted in, cached per colour.
fn themed(ctx: &egui::Context, set: &'static str, name: &str) -> ImageSource<'static> {
    themed_with(set, name, crate::theme::fg(ctx))
}

fn themed_with(set: &'static str, name: &str, color: egui::Color32) -> ImageSource<'static> {
    let Some(raw) = lookup(set, name) else {
        debug_assert!(false, "unknown {set} icon: {name}");
        return ImageSource::Bytes {
            uri: Cow::Borrowed("bytes://icon/missing.svg"),
            bytes: Bytes::Static(b""),
        };
    };
    let rgb = rgb_hex(color);
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let key = (set.to_owned(), name.to_owned(), rgb.clone());
    let bytes = cache
        .lock()
        .unwrap()
        .entry(key)
        .or_insert_with(|| {
            let text = String::from_utf8_lossy(raw)
                .replace("currentColor", &format!("#{}", rgb.to_uppercase()));
            Arc::from(text.into_bytes())
        })
        .clone();
    let prefix = if set == "ui" { "" } else { set };
    ImageSource::Bytes {
        uri: Cow::Owned(format!("bytes://icon/{prefix}{name}-{rgb}.svg")),
        bytes: Bytes::Shared(bytes),
    }
}

/// A full-colour asset, used as-is.
fn plain(set: &'static str, name: &str) -> ImageSource<'static> {
    match lookup(set, name) {
        Some(bytes) => ImageSource::Bytes {
            uri: Cow::Owned(format!("bytes://icon/{set}-{name}.svg")),
            bytes: Bytes::Static(bytes),
        },
        None => {
            debug_assert!(false, "unknown {set} icon: {name}");
            ImageSource::Bytes {
                uri: Cow::Borrowed("bytes://icon/missing.svg"),
                bytes: Bytes::Static(b""),
            }
        }
    }
}

pub fn ui(ctx: &egui::Context, name: &str) -> ImageSource<'static> {
    themed(ctx, "ui", name)
}

/// Like [`ui`] but with an explicit colour, for icons on filled backgrounds.
pub fn ui_colored(name: &str, color: egui::Color32) -> ImageSource<'static> {
    themed_with("ui", name, color)
}

/// Like [`entity`] but with an explicit colour, for icons on filled backgrounds.
pub fn entity_colored(name: &str, color: egui::Color32) -> ImageSource<'static> {
    themed_with("entity", name, color)
}

pub fn entity(ctx: &egui::Context, name: &str) -> ImageSource<'static> {
    themed(ctx, "entity", name)
}

pub fn illustration(ctx: &egui::Context, name: &str) -> ImageSource<'static> {
    themed(ctx, "illustration", name)
}

/// The brand logo mark (its `currentColor` strokes follow the theme).
pub fn logo_mark(ctx: &egui::Context) -> ImageSource<'static> {
    themed(ctx, "brand", "logo-mark")
}

pub fn node(family: NodeFamily) -> ImageSource<'static> {
    plain("node", family.icon_name())
}

pub fn status(name: &str) -> ImageSource<'static> {
    plain("status", name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_uri_carries_foreground_hex() {
        let ctx = egui::Context::default();
        ctx.set_theme(egui::ThemePreference::Light);
        let hex = rgb_hex(crate::theme::fg(&ctx));
        let ImageSource::Bytes { uri, bytes } = ui(&ctx, "close") else {
            panic!("expected bytes")
        };
        assert!(uri.contains(&hex), "{uri} should contain {hex}");
        let Bytes::Shared(b) = bytes else {
            panic!("expected shared bytes")
        };
        assert!(!String::from_utf8_lossy(&b).contains("currentColor"));
    }

    #[test]
    fn ui_colored_uris_differ_by_colour() {
        let uri = |c| match ui_colored("close", c) {
            ImageSource::Bytes { uri, .. } => uri.into_owned(),
            _ => panic!("expected bytes"),
        };
        let a = uri(egui::Color32::from_rgb(0x11, 0x22, 0x33));
        let b = uri(egui::Color32::from_rgb(0xAA, 0xBB, 0xCC));
        assert_ne!(a, b);
        assert!(a.contains("112233") && b.contains("aabbcc"));
    }

    #[test]
    fn every_table_entry_is_an_svg() {
        assert_eq!(all().count(), 76 + 11 + 18 + 11 + 7 + 1);
        for (set, name, bytes) in all() {
            let text =
                std::str::from_utf8(bytes).unwrap_or_else(|_| panic!("{set}/{name} is not UTF-8"));
            assert!(text.contains("<svg"), "{set}/{name} is not an SVG");
        }
    }

    #[test]
    fn every_node_family_has_a_chip() {
        use NodeFamily::*;
        for f in [
            Sequence,
            Set,
            Encapsulated,
            Context,
            Application,
            Private,
            Integer,
            Enumerated,
            Boolean,
            Real,
            Oid,
            String,
            Time,
            BitString,
            OctetString,
            Null,
            Unknown,
            Malformed,
        ] {
            assert!(lookup("node", f.icon_name()).is_some(), "{}", f.icon_name());
        }
    }
}
