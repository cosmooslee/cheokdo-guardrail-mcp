//! P2-F wire-compatible Ed25519 proofs for the direct worker.
//! Key material stays in OpenSSL after import. No Rust copy of a seed is retained.

use std::ffi::{c_char, c_int, c_void};
use std::ptr::{null, null_mut, NonNull};

#[link(name = "crypto")]
unsafe extern "C" {
    fn EVP_PKEY_new_raw_private_key_ex(
        libctx: *mut c_void,
        name: *const c_char,
        prop: *const c_char,
        key: *const u8,
        len: usize,
    ) -> *mut c_void;
    fn EVP_PKEY_get_raw_public_key(key: *const c_void, out: *mut u8, len: *mut usize) -> c_int;
    fn EVP_PKEY_new_raw_public_key_ex(
        libctx: *mut c_void,
        name: *const c_char,
        prop: *const c_char,
        key: *const u8,
        len: usize,
    ) -> *mut c_void;
    fn EVP_PKEY_free(key: *mut c_void);
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_DigestSignInit(
        ctx: *mut c_void,
        pctx: *mut *mut c_void,
        md: *const c_void,
        engine: *mut c_void,
        key: *mut c_void,
    ) -> c_int;
    fn EVP_DigestVerifyInit(
        ctx: *mut c_void,
        pctx: *mut *mut c_void,
        md: *const c_void,
        engine: *mut c_void,
        key: *mut c_void,
    ) -> c_int;
    fn EVP_DigestSign(
        ctx: *mut c_void,
        sig: *mut u8,
        len: *mut usize,
        message: *const u8,
        bytes: usize,
    ) -> c_int;
    fn EVP_DigestVerify(
        ctx: *mut c_void,
        sig: *const u8,
        len: usize,
        message: *const u8,
        bytes: usize,
    ) -> c_int;
}

struct Key(NonNull<c_void>);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owns one successful new_raw_* import and is never cloned.
        unsafe { EVP_PKEY_free(self.0.as_ptr()) };
    }
}

struct Context(NonNull<c_void>);

impl Context {
    fn new() -> Option<Self> {
        // SAFETY: fresh, uniquely owned one-shot digest context.
        NonNull::new(unsafe { EVP_MD_CTX_new() }).map(Self)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: paired with the successful allocation above on every exit.
        unsafe { EVP_MD_CTX_free(self.0.as_ptr()) };
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

struct Role {
    private: Key,
    public: Key,
    id: String,
}

impl Role {
    fn import(seed: &[u8; 32]) -> Option<Self> {
        let name = c"ED25519".as_ptr();
        let mut raw = [0; 32];
        let mut len = raw.len();
        // SAFETY: valid C literal and fixed-length buffers. Both constructors
        // copy their input. Use distinct public-only verification handles.
        unsafe {
            let private = Key(NonNull::new(EVP_PKEY_new_raw_private_key_ex(
                null_mut(),
                name,
                null(),
                seed.as_ptr(),
                seed.len(),
            ))?);
            if EVP_PKEY_get_raw_public_key(private.0.as_ptr(), raw.as_mut_ptr(), &mut len) != 1
                || len != raw.len()
            {
                return None;
            }
            let public = Key(NonNull::new(EVP_PKEY_new_raw_public_key_ex(
                null_mut(),
                name,
                null(),
                raw.as_ptr(),
                len,
            ))?);
            Some(Self {
                private,
                public,
                id: hex(&raw),
            })
        }
    }

    fn sign_checked(&self, message: &str) -> Option<String> {
        let signer = Context::new()?;
        let verifier = Context::new()?;
        let mut sig = [0; 64];
        let mut len = sig.len();
        // SAFETY: the key pair outlives both contexts. Ed25519 takes a null
        // digest and one-shot inputs. Check the output length before reuse.
        let ok = unsafe {
            EVP_DigestSignInit(
                signer.0.as_ptr(),
                null_mut(),
                null(),
                null_mut(),
                self.private.0.as_ptr(),
            ) == 1
                && EVP_DigestSign(
                    signer.0.as_ptr(),
                    sig.as_mut_ptr(),
                    &mut len,
                    message.as_ptr(),
                    message.len(),
                ) == 1
                && len == sig.len()
                && EVP_DigestVerifyInit(
                    verifier.0.as_ptr(),
                    null_mut(),
                    null(),
                    null_mut(),
                    self.public.0.as_ptr(),
                ) == 1
                && EVP_DigestVerify(
                    verifier.0.as_ptr(),
                    sig.as_ptr(),
                    len,
                    message.as_ptr(),
                    message.len(),
                ) == 1
        };
        ok.then(|| hex(&sig))
    }
}

fn lower_hex(s: &str, size: usize) -> bool {
    s.len() == size && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// Mirror nomos_v2.keys._message with lexically sorted fields. The plan is
// generated by Engine, whose only JSON string values are hex ledger IDs.
// Bound that alphabet explicitly so only double quotes need escaping.
fn envelope(
    scope: &str,
    fid: &str,
    issued: i64,
    plan: &str,
    inline: bool,
    claim: Option<&str>,
) -> Option<String> {
    if !lower_hex(scope, 64)
        || !lower_hex(fid, 30)
        || plan.is_empty()
        || !plan
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'"' | b',' | b'[' | b']'))
    {
        return None;
    }
    let inline = u8::from(inline);
    let plan = plan.replace('"', "\\\"");
    Some(match claim {
        None => format!(
            r#"["nomos-v2","nomos.frame.claim.v1",{{"fid":"{fid}","inline":{inline},"issued":{issued},"plan":"{plan}","scope":"{scope}"}}]"#
        ),
        Some(sig) if lower_hex(sig, 128) => format!(
            r#"["nomos-v2","nomos.frame.receipt.v1",{{"fid":"{fid}","inline":{inline},"issued":{issued},"plan":"{plan}","result":"COMMITTED","scope":"{scope}","sig":"{sig}"}}]"#
        ),
        _ => return None,
    })
}

pub(crate) struct Keys {
    issuer: Role,
    provider: Role,
}

impl Keys {
    pub(crate) fn new(issuer: &[u8; 32], provider: &[u8; 32]) -> Option<Self> {
        let issuer = Role::import(issuer)?;
        let provider = Role::import(provider)?;
        (issuer.id != provider.id).then_some(Self { issuer, provider })
    }

    pub(crate) fn issuer(&self) -> String {
        self.issuer.id.clone()
    }

    pub(crate) fn provider(&self) -> String {
        self.provider.id.clone()
    }

    pub(crate) fn claim(
        &self,
        scope: &str,
        fid: &str,
        issued: i64,
        plan: &str,
        inline: bool,
    ) -> Option<String> {
        self.issuer
            .sign_checked(&envelope(scope, fid, issued, plan, inline, None)?)
    }

    pub(crate) fn ticket(
        &self,
        scope: &str,
        fid: &str,
        issued: i64,
        plan: &str,
        inline: bool,
        sig: &str,
    ) -> Option<String> {
        self.provider
            .sign_checked(&envelope(scope, fid, issued, plan, inline, Some(sig))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FID: &str = "012345678901234567890123456789";
    const PLAN: &str = r#"[["cccccccccccccccccccccccccccccccc",4096,[1,0]],["dddddddddddddddddddddddddddddddd",10,[512]]]"#;

    #[test]
    fn python_frame_vectors() {
        // Generated independently using nomos_v2.keys.sign and fixed test seeds.
        let keys = Keys::new(&[1; 32], &[2; 32]).unwrap();
        let scope = "a".repeat(64);
        let issued = 1_780_000_000;
        assert_eq!(
            keys.issuer(),
            "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
        );
        assert_eq!(
            keys.provider(),
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"
        );

        for (inline, claim, ticket) in [
            (
                false,
                "b61b8a84ab5a5fd9dbffea6b07d0315f067c8bebb8c3dcc79569a9d46c911fb1e14417dc9a5d57ba50b27b9c56c0c5e16adb62d5ba504948371b2a7157b04802",
                "092896f8fb6ea8b456a10801930c350a486baece9056a37ef94ce2b20f7ab53aab2d2a8f79a95841001401ff5a2e81d4169d58488183b85650ac43de8f15270c",
            ),
            (
                true,
                "d16d18accdc0f825fa97e73ec006c4a8080be94bff3027e7d52e6d6418a0fac7c527870e645871a2e9adb7a4e78610a63dfe443094662cc7af457d801cd7770b",
                "034bf75e7cb47f37c9889b02c310182d8a23d29d7be9f8f0ab552ce8fa87754ffa8378c5a1b2d6def9c8b86382c461c5159f347e3f260c576067d78c4c98760d",
            ),
        ] {
            assert_eq!(keys.claim(&scope, FID, issued, PLAN, inline).as_deref(), Some(claim));
            assert_eq!(keys.ticket(&scope, FID, issued, PLAN, inline, claim).as_deref(), Some(ticket));
        }
    }

    #[test]
    fn rejects_noncanonical_inputs_and_duplicate_roles() {
        assert!(Keys::new(&[1; 32], &[1; 32]).is_none());
        let scope = "a".repeat(64);
        assert!(envelope(&scope, FID, 2, PLAN, false, Some(&"F".repeat(128))).is_none());
        assert!(envelope(&scope, "bad", 2, PLAN, false, None).is_none());
        assert!(envelope(&scope, FID, 2, "[]\n", false, None).is_none());
        assert!(envelope(&scope, FID, 2, "[\\]", false, None).is_none());
    }

    #[test]
    fn wrong_verifier_prevents_publication() {
        let mut keys = Keys::new(&[1; 32], &[2; 32]).unwrap();
        std::mem::swap(&mut keys.issuer.public, &mut keys.provider.public);
        assert!(keys.claim(&"a".repeat(64), FID, 2, PLAN, false).is_none());
    }
}
