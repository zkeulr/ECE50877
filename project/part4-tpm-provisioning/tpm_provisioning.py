"""PIN-gated ES256 passkey keys in a TPM 2.0, via tpm2-pytss (ESAPI).

    SRK  deterministic ECC P-256 storage primary under the owner hierarchy (noDA)
     `-- passkey keys  ECC P-256 sign-only, authPolicy = PolicyNV(PIN NV index)

    PIN verifier: an owner-hierarchy NV index whose authValue is the PIN.  The PIN is
    never stored as a copyable sealed blob, so NV_ChangeAuth revokes an old PIN instead
    of leaving an old blob that can be replayed.

    state/lockout.auth, pin.nv, keys/NAME.{pub,priv,pem}

    pip install tpm2-pytss cryptography      # needs libtss2-dev (+ pkg-config) to build
    export TPM2PYTSS_TCTI='swtpm:host=127.0.0.1,port=2321'    # or leave unset for the system TPM

    ./tpm_pin_demo.py provision | enroll NAME | sign NAME FILE | verify NAME FILE
                      change-pin | status | unlock | selftest
PIN comes from $TPM_PIN (and $TPM_NEW_PIN) or an interactive prompt.
Exit codes: 2 = wrong PIN, 3 = TPM in DA lockout.
"""
import contextlib
import getpass
import hashlib
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from tpm2_pytss import (
    ESAPI, ESYS_TR, TPM2_ALG, TPM2_CAP, TPM2_EO, TPM2_PT, TPM2_RC, TPM2_SE, TPM2_CC,
    TPM2B_DIGEST, TPM2B_NV_PUBLIC, TPM2B_PRIVATE, TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE,
    TPMA_NV, TPMS_NV_PUBLIC, TPMS_SENSITIVE_CREATE, TPMT_SIG_SCHEME, TPMT_SYM_DEF,
    TSS2_Exception,
)

# noDA matters: with a DA-protected SRK, *loading any child* (even with an empty SRK
# auth) is refused while the TPM is in lockout, so one PIN lockout would stall everything
# under the SRK.  The TCG SRK template sets noDA too; only the PIN NV index counts
# failures.
SRK_ATTRS = "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"
KEY_ATTRS = "sign|fixedtpm|fixedparent|sensitivedataorigin"
PIN_NV_ATTRS = "ownerwrite|ownerread|authread|authwrite"   # NO_DA deliberately clear
# authValue is the PIN for data use; authPolicy authorizes only the PIN-rotation
# admin command, so PolicyNV keeps working for existing passkeys.
PIN_NV_INDEX = 0x01500000
NULL_SYM = TPMT_SYM_DEF(algorithm=TPM2_ALG.NULL)


class PinError(Exception):
    """exit code 2 = wrong PIN, 3 = TPM in dictionary-attack lockout."""
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def _classify(e: TSS2_Exception):
    rc = e.rc
    base = rc & 0xBF if rc & 0x80 else rc & 0xFFF   # format-one codes carry handle/session/param bits
    if base == TPM2_RC.LOCKOUT:
        return PinError(3, "TPM is in DA lockout")
    if base in (TPM2_RC.AUTH_FAIL, TPM2_RC.BAD_AUTH):
        return PinError(2, "wrong PIN")
    return None


class Authenticator:
    def __init__(self, state, tcti=None, nv_index=None):
        self.state = Path(state)
        self.tcti = tcti
        self.nv_index = nv_index
        self.ctx = ESAPI(tcti=tcti)

    def close(self):
        self.ctx.close()

    def _prop(self, pt):
        _, cap = self.ctx.get_capability(TPM2_CAP.TPM_PROPERTIES, pt, 1)
        return cap.data.tpmProperties[0].value

    @contextlib.contextmanager
    def _handle(self, h):
        try:
            yield h
        finally:
            with contextlib.suppress(Exception):
                self.ctx.flush_context(h)

    @contextlib.contextmanager
    def _nv(self):
        """ESYS handle for the PIN NV index, closed without deleting the index."""
        meta = self._pin_meta()
        h = self.ctx.tr_from_tpmpublic(int(meta["index"]))
        try:
            yield h
        finally:
            with contextlib.suppress(Exception):
                self.ctx.tr_close(h)

    def _srk(self):
        h, *_ = self.ctx.create_primary(
            TPM2B_SENSITIVE_CREATE(), TPM2B_PUBLIC.parse("ecc256:aes128cfb", objectAttributes=SRK_ATTRS))
        return self._handle(h)

    def _load(self, srk, base: Path):
        pub = TPM2B_PUBLIC.unmarshal(base.with_suffix(".pub").read_bytes())[0]
        priv = TPM2B_PRIVATE.unmarshal(base.with_suffix(".priv").read_bytes())[0]
        return self._handle(self.ctx.load(srk, priv, pub))

    def _session(self, srk, kind):
        """Salted session: ESAPI encrypts a random salt to the SRK's public key."""
        return self._handle(self.ctx.start_auth_session(srk, ESYS_TR.NONE, kind, NULL_SYM, TPM2_ALG.SHA256))

    def _pin_meta(self):
        return json.loads((self.state / "pin.nv").read_text())

    def _pin_data(self):
        return bytes.fromhex(self._pin_meta()["data"])

    def _policy_pin(self, srk, pin, policy_session):
        """PolicyNV(PIN NV index) on `policy_session`, authorised by an HMAC session.

        The PIN is the NV index authValue.  The index Name and its stored verifier are
        fixed across PIN changes, so passkeys keep working while old PINs stop working.
        """
        with self._nv() as nv, self._session(srk, TPM2_SE.HMAC) as hmac:
            self.ctx.tr_set_auth(nv, pin.encode())
            try:
                self.ctx.policy_nv(nv, nv, policy_session, self._pin_data(),
                                   TPM2_EO.EQ, 0, session1=hmac)
            except TSS2_Exception as e:
                raise _classify(e) or e

    def status(self):
        return dict(failed=self._prop(TPM2_PT.LOCKOUT_COUNTER), max=self._prop(TPM2_PT.MAX_AUTH_FAIL),
                    recovery=self._prop(TPM2_PT.LOCKOUT_INTERVAL), lockout_recovery=self._prop(TPM2_PT.LOCKOUT_RECOVERY))

    def pin_status(self):
        """Return (locked out, failed attempts recorded) from the TPM."""
        in_lockout = 1 << 9  # TPMA_PERMANENT.inLockout
        return bool(self._prop(TPM2_PT.PERMANENT) & in_lockout), bool(
            self._prop(TPM2_PT.LOCKOUT_COUNTER)
        )

    def provision(self, pin, max_tries=5, recovery=1, lockout_recovery=86400):
        if (self.state / "pin.nv").exists() or (self.state / "pin.pub").exists():
            raise SystemExit(f"already provisioned ({self.state})")
        (self.state / "keys").mkdir(parents=True, exist_ok=True)
        la_file = self.state / "lockout.auth"
        # TPMA_PERMANENT.lockoutAuthSet is bit 2
        if self._prop(TPM2_PT.PERMANENT) & (1 << 2):
            if not la_file.exists():
                raise SystemExit(f"TPM lockoutAuth already set by someone else; put it in {la_file}")
            la = la_file.read_bytes()
        else:
            la = os.urandom(32)
            la_file.write_bytes(la)
            self.ctx.hierarchy_change_auth(ESYS_TR.LOCKOUT, la)
        self.ctx.tr_set_auth(ESYS_TR.LOCKOUT, la)
        self.ctx.dictionary_attack_parameters(max_tries, recovery, lockout_recovery)

        index = int(self.nv_index if self.nv_index is not None else PIN_NV_INDEX)
        data = os.urandom(32)
        # NV_ChangeAuth is an admin command, so the index must carry an authPolicy.
        # Pin it to exactly that command; data access still uses the authValue (PIN).
        trial = self.ctx.start_auth_session(
            ESYS_TR.NONE, ESYS_TR.NONE, TPM2_SE.TRIAL, NULL_SYM, TPM2_ALG.SHA256)
        try:
            self.ctx.policy_command_code(trial, TPM2_CC.NV_ChangeAuth)
            change_policy = bytes(self.ctx.policy_get_digest(trial))
        finally:
            with contextlib.suppress(Exception):
                self.ctx.flush_context(trial)
        nvpub = TPM2B_NV_PUBLIC(nvPublic=TPMS_NV_PUBLIC(
            nvIndex=index,
            nameAlg=TPM2_ALG.SHA256,
            attributes=TPMA_NV.parse(PIN_NV_ATTRS),
            authPolicy=TPM2B_DIGEST(change_policy),
            dataSize=len(data),
        ))

        # Do not silently clobber an NV index that belongs to someone else.
        try:
            existing = self.ctx.tr_from_tpmpublic(index)
        except TSS2_Exception:
            pass
        else:
            with contextlib.suppress(Exception):
                self.ctx.tr_close(existing)
            raise SystemExit(f"NV index 0x{index:08x} is already defined")

        nv = self.ctx.nv_define_space(pin.encode(), nvpub)
        try:
            self.ctx.nv_write(nv, data, auth_handle=ESYS_TR.OWNER)
            meta = {"index": index, "data": data.hex()}
            tmp = self.state / "pin.nv.tmp"
            tmp.write_text(json.dumps(meta))
            os.replace(tmp, self.state / "pin.nv")
        except Exception:
            with contextlib.suppress(Exception):
                self.ctx.nv_undefine_space(nv)
            raise
        finally:
            with contextlib.suppress(Exception):
                self.ctx.tr_close(nv)

    def enroll(self, name, pin):
        base = self.state / "keys" / name
        if base.with_suffix(".pub").exists():
            raise SystemExit(f"{name} exists")
        with self._srk() as srk:
            with self._session(srk, TPM2_SE.POLICY) as policy:
                self._policy_pin(srk, pin, policy)
                digest = bytes(self.ctx.policy_get_digest(policy))
            priv, pub, *_ = self.ctx.create(
                srk, TPM2B_SENSITIVE_CREATE(),
                TPM2B_PUBLIC.parse("ecc256:ecdsa-sha256", objectAttributes=KEY_ATTRS, authPolicy=digest))
        base.with_suffix(".pub").write_bytes(pub.marshal())
        base.with_suffix(".priv").write_bytes(priv.marshal())
        public_key = pub.to_pem()
        base.with_suffix(".pem").write_bytes(public_key)
        return public_key

    def sign(self, name, data: bytes, pin):
        """ES256: returns an ASN.1 DER ECDSA signature over sha256(data)."""
        with self._srk() as srk, \
                self._load(srk, self.state / "keys" / name) as key_h:
            with self._session(srk, TPM2_SE.POLICY) as policy:
                self._policy_pin(srk, pin, policy)
                sig = self.ctx.sign(key_h, hashlib.sha256(data).digest(),
                                    TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), None, session1=policy)
        e = sig.signature.ecdsa
        return encode_dss_signature(int.from_bytes(bytes(e.signatureR), "big"),
                                    int.from_bytes(bytes(e.signatureS), "big"))

    def sign_without_pin(self, name, data: bytes):
        """Negative test: the key must refuse a plain password session."""
        with self._srk() as srk, self._load(srk, self.state / "keys" / name) as key_h:
            self.ctx.sign(key_h, hashlib.sha256(data).digest(), TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), None,
                          session1=ESYS_TR.PASSWORD)

    def change_pin(self, old, new):
        """Rotate the NV authValue in the TPM; no copyable PIN blob is left behind.

        The old PIN is proved with an authenticated read (so the caller must know it),
        then NV_ChangeAuth re-keys the index under its admin policy.  The index Name and
        stored verifier do not change, so existing passkeys keep working.
        """
        data = self._pin_data()
        with self._nv() as nv:
            self.ctx.tr_set_auth(nv, old.encode())
            try:
                self.ctx.nv_read(nv, len(data), session1=ESYS_TR.PASSWORD)
            except TSS2_Exception as e:
                raise _classify(e) or e
            policy = self.ctx.start_auth_session(
                ESYS_TR.NONE, ESYS_TR.NONE, TPM2_SE.POLICY, NULL_SYM, TPM2_ALG.SHA256)
            try:
                self.ctx.policy_command_code(policy, TPM2_CC.NV_ChangeAuth)
                self.ctx.nv_change_auth(nv, new.encode(), session1=policy)
            except TSS2_Exception as e:
                raise _classify(e) or e
            finally:
                with contextlib.suppress(Exception):
                    self.ctx.flush_context(policy)

    def deprovision(self):
        """Undefine the PIN NV index (test/reset helper)."""
        try:
            meta = self._pin_meta()
        except (OSError, ValueError):
            return
        try:
            nv = self.ctx.tr_from_tpmpublic(int(meta["index"]))
            try:
                self.ctx.nv_undefine_space(nv)
            finally:
                with contextlib.suppress(Exception):
                    self.ctx.tr_close(nv)
        except TSS2_Exception:
            pass

    def unlock(self):
        self.ctx.tr_set_auth(ESYS_TR.LOCKOUT, (self.state / "lockout.auth").read_bytes())
        self.ctx.dictionary_attack_lock_reset()


def verify(state, name, data: bytes, der_sig: bytes) -> bool:
    pub = serialization.load_pem_public_key((Path(state) / "keys" / f"{name}.pem").read_bytes())
    try:
        pub.verify(der_sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def selftest(tcti):
    ok = bad = 0

    def check(label, fn, expect=None):
        """expect=None: must succeed; expect=<int>: must raise PinError with that code;
        expect=Exception subclass: must raise it."""
        nonlocal ok, bad
        try:
            fn()
            good = expect is None
            note = "" if good else " (did not fail)"
        except PinError as e:
            good = expect == e.code
            note = "" if good else f" (PinError {e.code}: {e})"
        except TSS2_Exception as e:
            good = expect is TSS2_Exception
            note = "" if good else f" ({e})"
        except AssertionError as e:
            good = False
            note = f" ({e})" if str(e) else ""
        print(("PASS  " if good else "FAIL  ") + label + note)
        ok, bad = ok + good, bad + (not good)

    with tempfile.TemporaryDirectory() as tmp:
        # Use a test-only NV index so repeated self-tests do not collide.
        test_index = 0x01600000 + secrets.randbelow(0x00100000)
        a = Authenticator(Path(tmp) / "state", tcti, nv_index=test_index)
        msg = b"hello passkey"
        try:
            a.provision("123456", max_tries=3)
            print("status:", a.status())
            check("PIN verifier is TPM NV metadata, not a sealed blob",
                  lambda: None if not (a.state / "pin.priv").exists()
                  else (_ for _ in ()).throw(AssertionError("pin.priv exists")))
            check("enroll alice with the right PIN", lambda: a.enroll("alice", "123456"))
            sigs = {}
            check("sign with the right PIN", lambda: sigs.update(s=a.sign("alice", msg, "123456")))
            check("signature verifies (cryptography)", lambda: (_ for _ in ()).throw(AssertionError)
                  if not verify(a.state, "alice", msg, sigs["s"]) else None)
            check("key refuses a plain password session (no PIN)", lambda: a.sign_without_pin("alice", msg), TSS2_Exception)
            check("wrong PIN refused (1 of 3)", lambda: a.sign("alice", msg, "000000"), 2)
            print("status:", a.status())
            check("wrong PIN refused (2 of 3)", lambda: a.sign("alice", msg, "000000"), 2)
            check("wrong PIN refused (3 of 3)", lambda: a.sign("alice", msg, "000000"), 2)
            check("RIGHT PIN refused while locked out", lambda: a.sign("alice", msg, "123456"), 3)
            print("status:", a.status())
            check("unlock with lockoutAuth", a.unlock)
            check("right PIN works again", lambda: a.sign("alice", msg, "123456"))
            check("wrong PIN refused during enrollment", lambda: a.enroll("bob", "000000"), 2)
            check("enrollment succeeds after a wrong PIN", lambda: a.enroll("bob", "123456"))

            check("change PIN", lambda: a.change_pin("123456", "654321"))
            check("existing passkey works with new PIN (no re-enroll)", lambda: a.sign("alice", msg, "654321"))
            check("old PIN refused after PIN change", lambda: a.sign("alice", msg, "123456"), 2)
            check("wrong old PIN rejected by change-pin", lambda: a.change_pin("111111", "222222"), 2)
            a.unlock()
            check("old PIN still refused after unlock", lambda: a.sign("alice", msg, "123456"), 2)
            check("new PIN still works after the old-PIN attempt", lambda: a.sign("alice", msg, "654321"))
        finally:
            a.deprovision()
            a.close()
    print(f"\n{ok} passed, {bad} failed")
    return bad == 0


def get_pin(env, prompt):
    v = os.environ.get(env) or getpass.getpass(prompt)
    if not v:
        raise SystemExit("empty PIN")
    return v


def main(argv):
    if not argv:
        print(__doc__)
        return 1
    tcti = os.environ.get("TPM2PYTSS_TCTI") or os.environ.get("TPM2TOOLS_TCTI") or None
    state = os.environ.get("STATE", str(Path.cwd() / "tpm-state"))
    nv_index = os.environ.get("TPM_PIN_NV_INDEX")
    nv_index = int(nv_index, 0) if nv_index else None
    cmd, args = argv[0], argv[1:]
    if cmd == "selftest":
        return 0 if selftest(tcti) else 1
    if cmd == "verify":
        name, f = args
        ok = verify(state, name, Path(f).read_bytes(), Path(f + ".sig").read_bytes())
        print("Verified OK" if ok else "Verification FAILURE")
        return 0 if ok else 1
    a = Authenticator(state, tcti, nv_index=nv_index)
    try:
        if cmd == "provision":
            a.provision(get_pin("TPM_PIN", "New PIN: "), int(os.environ.get("MAX_TRIES", 5)),
                        int(os.environ.get("RECOVERY", 600)), int(os.environ.get("LOCKOUT_RECOVERY", 86400)))
            print("provisioned;", a.status())
        elif cmd == "enroll":
            a.enroll(args[0], get_pin("TPM_PIN", "PIN: "))
            print(f"enrolled {args[0]} (public key: {a.state / 'keys' / (args[0] + '.pem')})")
        elif cmd == "sign":
            name, f = args
            Path(f + ".sig").write_bytes(a.sign(name, Path(f).read_bytes(), get_pin("TPM_PIN", "PIN: ")))
            print(f"signed -> {f}.sig  (DER ECDSA, ES256)")
        elif cmd == "change-pin":
            a.change_pin(get_pin("TPM_PIN", "Current PIN: "), get_pin("TPM_NEW_PIN", "New PIN: "))
            print("PIN changed (old PIN revoked; passkeys keep working: their policy names the PIN NV index)")
        elif cmd == "status":
            print(a.status())
        elif cmd == "unlock":
            a.unlock()
            print(a.status())
        else:
            print(__doc__)
            return 1
    except PinError as e:
        print(e, file=sys.stderr)
        return e.code
    finally:
        a.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
