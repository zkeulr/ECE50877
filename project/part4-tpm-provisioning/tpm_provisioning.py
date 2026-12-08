"""PIN-gated ES256 passkey keys in a TPM 2.0, via tpm2-pytss (ESAPI).

    SRK  deterministic ECC P-256 storage primary under the owner hierarchy (noDA)
     `-- passkey keys  ECC P-256 sign-only, authValue = PIN, authPolicy = PolicyAuthValue

    state/lockout.auth, keys/NAME.{pub,priv,pem,name}

    pip install tpm2-pytss cryptography      # needs libtss2-dev (+ pkg-config) to build
    export TPM2PYTSS_TCTI='swtpm:host=127.0.0.1,port=2321'    # or leave unset for the system TPM

    ./tpm_pin_demo.py provision | enroll NAME | sign NAME FILE | verify NAME FILE
                      change-pin | status | unlock | selftest | pin-selftest
PIN comes from $TPM_PIN (and $TPM_NEW_PIN) or an interactive prompt.
Exit codes: 2 = wrong PIN, 3 = TPM in DA lockout.
"""
import contextlib
import getpass
import hashlib
import json
import logging
import os
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from tpm2_pytss import (
    ESAPI, ESYS_TR, TPM2_ALG, TPM2_CAP, TPM2_PT, TPM2_RC, TPM2_SE, TPM2B_PRIVATE,
    TPM2B_PUBLIC, TPM2B_SENSITIVE_CREATE, TPMS_SENSITIVE_CREATE, TPMT_SIG_SCHEME,
    TPMT_SYM_DEF, TSS2_Exception,
)

# noDA matters: with a DA-protected SRK, *loading any child* (even with an empty SRK
# auth) is refused while the TPM is in lockout, so one PIN lockout would stall everything
# under the SRK.  The TCG SRK template sets noDA too; only the PIN object counts failures.
SRK_ATTRS = "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda"
KEY_ATTRS = "sign|fixedtpm|fixedparent|sensitivedataorigin"
NULL_SYM = TPMT_SYM_DEF(algorithm=TPM2_ALG.NULL)
AES_CFB = TPMT_SYM_DEF.parse("aes128cfb")


class PinError(Exception):
    """exit code 2 = wrong PIN, 3 = TPM in dictionary-attack lockout."""
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def _classify(e: TSS2_Exception):
    rc = e.rc
    # Format-one TPM errors can carry handle/session/parameter indexes. Strip
    # those bits before comparing the base code; leave TSS2 layer errors intact.
    base = rc & ~0xF40 if rc & 0x80 else rc & 0xFFF
    if base == TPM2_RC.LOCKOUT:
        return PinError(3, "TPM is in DA lockout")
    if base in (TPM2_RC.AUTH_FAIL, TPM2_RC.BAD_AUTH):
        return PinError(2, "wrong PIN")
    return None


def _classification_selftest():
    cases = ((0x98E, 2), (0x9A2, 2), (0x921, 3), (0x902, None), (0xDEAD, None))
    for rc, expected in cases:
        result = _classify(TSS2_Exception(rc))
        actual = result.code if result is not None else None
        if actual != expected:
            raise AssertionError(f"TPM RC 0x{rc:x} classified as {actual}, expected {expected}")


class Authenticator:
    def __init__(self, state, tcti=None):
        self.state = Path(state)
        self.ctx = ESAPI(tcti=tcti)

    def close(self):
        self.ctx.close()

    def _ensure_state_dir(self):
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        st = self.state.lstat()
        if not self.state.is_dir() or self.state.is_symlink():
            raise RuntimeError(f"unsafe TPM state directory: {self.state}")
        if st.st_uid != os.geteuid():
            raise RuntimeError(f"TPM state directory is not owned by uid {os.geteuid()}: {self.state}")
        os.chmod(self.state, 0o700)

    @staticmethod
    def _key_base(state: Path, name: str) -> Path:
        if not name or name in (".", "..") or Path(name).name != name or "/" in name:
            raise ValueError("key name must be a single path component")
        return state / "keys" / name

    @staticmethod
    def _write_state_file(path: Path, data: bytes, mode=0o600):
        if path.is_symlink():
            raise RuntimeError(f"refusing symlink in TPM state: {path}")
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
            Authenticator._fsync_dir(path.parent)
        finally:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()

    @staticmethod
    def _fsync_dir(path: Path):
        dir_fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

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

    def _srk(self):
        h, *_ = self.ctx.create_primary(
            TPM2B_SENSITIVE_CREATE(), TPM2B_PUBLIC.parse("ecc256:aes128cfb", objectAttributes=SRK_ATTRS))
        return self._handle(h)

    def _load(self, srk, base: Path):
        pub_path, priv_path = base.with_suffix(".pub"), base.with_suffix(".priv")
        if pub_path.is_symlink() or priv_path.is_symlink():
            raise RuntimeError(f"refusing symlink in TPM state for {base.name}")
        pub = TPM2B_PUBLIC.unmarshal(pub_path.read_bytes())[0]
        priv = TPM2B_PRIVATE.unmarshal(priv_path.read_bytes())[0]
        name_path = base.with_suffix(".name")
        if name_path.is_symlink() or not name_path.is_file():
            raise RuntimeError(f"missing or unsafe expected TPM Name for {base.name}")
        if name_path.read_bytes() != pub.get_name().marshal():
            raise RuntimeError(f"TPM Name mismatch for {base.name}")
        logging.info("TPM command=Load stage=object-load object_name=%s", pub.get_name().marshal().hex())
        return self._handle(self.ctx.load(srk, priv, pub))

    def _recover_pin_change(self):
        """Finish an interrupted PIN change once its commit manifest exists."""
        key_dir = self.state / "keys"
        if not key_dir.exists():
            return
        for tx_dir in sorted(key_dir.glob(".pin-change-*")):
            manifest = tx_dir / "manifest.json"
            if manifest.is_symlink():
                raise RuntimeError("unsafe PIN-change transaction manifest")
            if not manifest.exists():
                shutil.rmtree(tx_dir)
                continue
            transaction = json.loads(manifest.read_text())
            for name in transaction:
                if Path(name).name != name or not name.endswith(".priv"):
                    raise RuntimeError("invalid PIN-change transaction entry")
                staged = tx_dir / name
                if staged.is_symlink() or not staged.is_file():
                    raise RuntimeError("incomplete PIN-change transaction")
                self._write_state_file(key_dir / name, staged.read_bytes())
            shutil.rmtree(tx_dir)
            self._fsync_dir(key_dir)

    def _session(self, srk, kind, *, encrypt=False):
        """Start a salted session, enabling AES-CFB parameter encryption when requested."""
        symmetric = AES_CFB if encrypt else NULL_SYM
        return self._handle(
            self.ctx.start_auth_session(srk, ESYS_TR.NONE, kind, symmetric, TPM2_ALG.SHA256)
        )

    def status(self):
        return dict(failed=self._prop(TPM2_PT.LOCKOUT_COUNTER), max=self._prop(TPM2_PT.MAX_AUTH_FAIL),
                    recovery=self._prop(TPM2_PT.LOCKOUT_INTERVAL), lockout_recovery=self._prop(TPM2_PT.LOCKOUT_RECOVERY))

    def pin_status(self):
        """Return the TPM-wide lockout flag and actual failed-attempt count."""
        in_lockout = 1 << 9  # TPMA_PERMANENT.inLockout
        return bool(self._prop(TPM2_PT.PERMANENT) & in_lockout), self._prop(TPM2_PT.LOCKOUT_COUNTER)

    def configure_lockout(self, max_tries=5, recovery=600, lockout_recovery=86400):
        """Initialize device-wide DA policy. Call only during explicit device setup."""
        self._ensure_state_dir()
        la_file = self.state / "lockout.auth"
        if self._prop(TPM2_PT.PERMANENT) & (1 << 2):
            if la_file.is_symlink() or not la_file.is_file():
                raise SystemExit(f"TPM lockoutAuth already set; provide its protected value in {la_file}")
            la = la_file.read_bytes()
        else:
            la = os.urandom(32)
            self._write_state_file(la_file, la)
            self.ctx.hierarchy_change_auth(ESYS_TR.LOCKOUT, la)
        self.ctx.tr_set_auth(ESYS_TR.LOCKOUT, la)
        self.ctx.dictionary_attack_parameters(max_tries, recovery, lockout_recovery)

    def provision(self):
        self._ensure_state_dir()
        if (self.state / "pin.pub").exists() or (self.state / "pin.priv").exists():
            raise SystemExit("legacy PIN-anchor state detected; re-enroll keys into the per-key PIN format")
        la_file = self.state / "lockout.auth"
        if not la_file.exists() and (self.state.parent / "lockout.auth").is_file():
            la_file = self.state.parent / "lockout.auth"
        if la_file.is_symlink() or not la_file.is_file() or not self._prop(TPM2_PT.PERMANENT) & (1 << 2):
            raise SystemExit("TPM lockout policy is not initialized; run configure-lockout during device setup")
        (self.state / "keys").mkdir(parents=True, exist_ok=True, mode=0o700)
        # The PIN is applied to each application key during enrollment. Keeping
        # a separate PIN object would make its replaceable blob an authorization anchor.

    def enroll(self, name, pin):
        self._ensure_state_dir()
        self._recover_pin_change()
        base = self._key_base(self.state, name)
        base.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        key_dir = base.parent.lstat()
        if base.parent.is_symlink() or key_dir.st_uid != os.geteuid():
            raise RuntimeError(f"unsafe key directory: {base.parent}")
        os.chmod(base.parent, 0o700)
        if base.with_suffix(".pub").exists():
            raise SystemExit(f"{name} exists")
        existing = sorted(base.parent.glob("*.priv"))
        if existing:
            self.sign(existing[0].stem, b"enrollment PIN check", pin)
        with self._srk() as srk:
            with self._session(srk, TPM2_SE.POLICY) as policy:
                self.ctx.policy_auth_value(policy)
                digest = bytes(self.ctx.policy_get_digest(policy))
            with self._session(srk, TPM2_SE.HMAC, encrypt=True) as hmac:
                try:
                    priv, pub, *_ = self.ctx.create(
                        srk, TPM2B_SENSITIVE_CREATE(TPMS_SENSITIVE_CREATE(userAuth=pin.encode())),
                        TPM2B_PUBLIC.parse("ecc256:ecdsa-sha256", objectAttributes=KEY_ATTRS,
                                           authPolicy=digest), session1=hmac)
                except TSS2_Exception as e:
                    raise _classify(e) or e
        self._write_state_file(base.with_suffix(".pub"), pub.marshal(), 0o644)
        self._write_state_file(base.with_suffix(".priv"), priv.marshal())
        self._write_state_file(base.with_suffix(".name"), pub.get_name().marshal(), 0o644)
        public_key = pub.to_pem()
        self._write_state_file(base.with_suffix(".pem"), public_key, 0o644)
        logging.info("TPM command=Create stage=pin-authorized-key object_name=%s",
                     pub.get_name().marshal().hex())
        return public_key

    def sign(self, name, data: bytes, pin):
        """ES256: returns an ASN.1 DER ECDSA signature over sha256(data)."""
        self._recover_pin_change()
        base = self._key_base(self.state, name)
        with self._srk() as srk, self._load(srk, base) as key_h:
            self.ctx.tr_set_auth(key_h, pin.encode())
            with self._session(srk, TPM2_SE.POLICY) as policy:
                self.ctx.policy_auth_value(policy)
                try:
                    sig = self.ctx.sign(key_h, hashlib.sha256(data).digest(),
                                        TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), None, session1=policy)
                except TSS2_Exception as e:
                    if _classify(e) is None:
                        logging.error("TPM command=Sign stage=policy-auth-value object_name=%s error_class=%s rc=0x%x",
                                      (base.with_suffix(".name").read_bytes().hex()), type(e).__name__, e.rc)
                    raise _classify(e) or e
                logging.info("TPM command=Sign stage=policy-auth-value object_name=%s",
                             base.with_suffix(".name").read_bytes().hex())
        e = sig.signature.ecdsa
        return encode_dss_signature(int.from_bytes(bytes(e.signatureR), "big"),
                                    int.from_bytes(bytes(e.signatureS), "big"))

    def sign_without_pin(self, name, data: bytes):
        """Negative test: the key must refuse a plain password session."""
        base = self._key_base(self.state, name)
        with self._srk() as srk, self._load(srk, base) as key_h:
            self.ctx.sign(key_h, hashlib.sha256(data).digest(), TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), None,
                          session1=ESYS_TR.PASSWORD)

    def change_pin(self, old, new):
        self._recover_pin_change()
        key_dir = self.state / "keys"
        paths = sorted(key_dir.glob("*.priv"))
        if not paths:
            raise RuntimeError("no enrolled TPM keys to update")
        staged = []
        with self._srk() as srk:
            for priv_path in paths:
                base = priv_path.with_suffix("")
                with self._load(srk, base) as key_h:
                    self.ctx.tr_set_auth(key_h, old.encode())
                    with self._session(srk, TPM2_SE.HMAC, encrypt=True) as hmac:
                        try:
                            changed = self.ctx.object_change_auth(
                                key_h, srk, new.encode(), session1=hmac)
                        except TSS2_Exception as e:
                            raise _classify(e) or e
                    staged.append((priv_path, bytes(changed.marshal())))
        # Persist all replacements and a commit manifest before touching live
        # blobs. Startup and every subsequent operation replay this idempotently.
        tx_dir = Path(tempfile.mkdtemp(prefix=".pin-change-", dir=key_dir))
        os.chmod(tx_dir, 0o700)
        names = []
        try:
            for path, blob in staged:
                self._write_state_file(tx_dir / path.name, blob)
                names.append(path.name)
            self._write_state_file(tx_dir / "manifest.json", json.dumps(names).encode())
            self._fsync_dir(key_dir)
            self._recover_pin_change()
        except Exception:
            # If commit intent exists, leave it for deterministic recovery.
            if not (tx_dir / "manifest.json").exists():
                shutil.rmtree(tx_dir, ignore_errors=True)
            raise

    def unlock(self):
        la_file = self.state / "lockout.auth"
        if not la_file.exists():
            la_file = self.state.parent / "lockout.auth"
        self.ctx.tr_set_auth(ESYS_TR.LOCKOUT, la_file.read_bytes())
        self.ctx.dictionary_attack_lock_reset()


def verify(state, name, data: bytes, der_sig: bytes) -> bool:
    pub = serialization.load_pem_public_key((Path(state) / "keys" / f"{name}.pem").read_bytes())
    try:
        pub.verify(der_sig, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def _provider_selftest(tcti):
    """Exercise an ephemeral TPM signing key without touching PIN state."""
    a = Authenticator(".", tcti)
    msg = b"ECE50877 ephemeral TPM provider self-test"
    try:
        with a._srk() as srk:
            priv, pub, *_ = a.ctx.create(
                srk, TPM2B_SENSITIVE_CREATE(),
                TPM2B_PUBLIC.parse(
                    "ecc256:ecdsa-sha256", objectAttributes=KEY_ATTRS + "|userwithauth"))
            with a._handle(a.ctx.load(srk, priv, pub)) as key_h:
                sig = a.ctx.sign(key_h, hashlib.sha256(msg).digest(),
                                 TPMT_SIG_SCHEME(scheme=TPM2_ALG.NULL), None,
                                 session1=ESYS_TR.PASSWORD)
        e = sig.signature.ecdsa
        der_sig = encode_dss_signature(int.from_bytes(bytes(e.signatureR), "big"),
                                       int.from_bytes(bytes(e.signatureS), "big"))
        public_key = serialization.load_pem_public_key(pub.to_pem())
        public_key.verify(der_sig, msg, ec.ECDSA(hashes.SHA256()))
    finally:
        a.close()


def selftest(tcti):
    """Run only the ephemeral provider check; do not alter DA policy or user state."""
    try:
        _classification_selftest()
        _provider_selftest(tcti)
    except Exception as e:
        print(f"FAIL  ephemeral provider self-test ({type(e).__name__}: {e})")
        return False
    print("PASS  ephemeral provider key creates, signs, verifies, and flushes without PIN state")
    return True


def pin_selftest(tcti):
    """Destructive PIN/DA integration test. Restrict it to a disposable swtpm."""
    if not tcti or not tcti.startswith("swtpm:"):
        print("FAIL  pin-selftest requires an explicitly configured disposable swtpm TCTI")
        return False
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
        except Exception as e:
            good = expect is type(e) or isinstance(expect, type) and isinstance(e, expect)
            note = "" if good else f" ({type(e).__name__}: {e})"
        print(("PASS  " if good else "FAIL  ") + label + note)
        ok, bad = ok + good, bad + (not good)

    with tempfile.TemporaryDirectory() as tmp:
        try:
            a = Authenticator(Path(tmp) / "state", tcti)
        except Exception as e:
            print(f"FAIL  TPM session setup ({type(e).__name__}: {e})")
            return False
        msg = b"hello passkey"
        try:
            a.configure_lockout(max_tries=3, recovery=1, lockout_recovery=86400)
            a.provision()
        except Exception as e:
            print(f"FAIL  TPM provisioning ({type(e).__name__}: {e})")
            a.close()
            return False
        print("status:", a.status())
        check("enroll alice with the right PIN", lambda: a.enroll("alice", "123456"))
        alice_name = a.state / "keys" / "alice.name"
        recorded_name = alice_name.read_bytes()
        alice_name.write_bytes(recorded_name + b"tamper")
        check("modified TPM Name is rejected before key use",
              lambda: a.sign("alice", msg, "123456"), RuntimeError)
        alice_name.write_bytes(recorded_name)
        sigs = {}
        check("sign with the right PIN", lambda: sigs.update(s=a.sign("alice", msg, "123456")))
        def verify_alice_signature():
            if not verify(a.state, "alice", msg, sigs["s"]):
                raise AssertionError("signature did not verify")
        check("signature verifies (cryptography)", verify_alice_signature)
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

        old_blob = (a.state / "keys" / "alice.priv").read_bytes()
        check("change PIN", lambda: a.change_pin("123456", "654321"))
        check("existing passkey works with new PIN (no re-enroll)", lambda: a.sign("alice", msg, "654321"))
        check("old PIN refused on current key", lambda: a.sign("alice", msg, "123456"), 2)
        check("wrong old PIN rejected by change-pin", lambda: a.change_pin("111111", "222222"), 2)
        # TPM DA failures are device-wide and a successful authorization does
        # not necessarily clear the failure counter. Reset the simulator's
        # DA counter before exercising the remaining per-key PIN assertions.
        check("reset DA counter before checking all enrolled keys", a.unlock)
        check("PIN change updates every enrolled key", lambda: a.sign("bob", msg, "654321"))
        check("old PIN rejected for every enrolled key", lambda: a.sign("bob", msg, "123456"), 2)
        a.unlock()
        new_blob = (a.state / "keys" / "alice.priv").read_bytes()
        tx_dir = Path(tempfile.mkdtemp(prefix=".pin-change-test-", dir=a.state / "keys"))
        a._write_state_file(tx_dir / "alice.priv", new_blob)
        a._write_state_file(tx_dir / "manifest.json", json.dumps(["alice.priv"]).encode())
        (a.state / "keys" / "alice.priv").write_bytes(old_blob)
        check("interrupted multi-key PIN change is replayed before use", a._recover_pin_change)
        check("recovered key uses the new PIN", lambda: a.sign("alice", msg, "654321"))
        a.unlock()
        (a.state / "keys" / "alice.priv").write_bytes(old_blob)
        check("CAVEAT confirmed: restoring an old key blob restores its old PIN authorization",
              lambda: a.sign("alice", msg, "123456"))
        (a.state / "keys" / "alice.priv").write_bytes(new_blob)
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
    cmd, args = argv[0], argv[1:]
    if cmd == "selftest":
        return 0 if selftest(tcti) else 1
    if cmd == "pin-selftest":
        return 0 if pin_selftest(tcti) else 1
    if cmd == "verify":
        name, f = args
        ok = verify(state, name, Path(f).read_bytes(), Path(f + ".sig").read_bytes())
        print("Verified OK" if ok else "Verification FAILURE")
        return 0 if ok else 1
    a = Authenticator(state, tcti)
    try:
        if cmd == "provision":
            a.provision()
            print("provisioned;", a.status())
        elif cmd == "configure-lockout":
            a.configure_lockout(int(os.environ.get("MAX_TRIES", 5)),
                                int(os.environ.get("RECOVERY", 600)),
                                int(os.environ.get("LOCKOUT_RECOVERY", 86400)))
            print("device lockout policy initialized;", a.status())
        elif cmd == "enroll":
            a.enroll(args[0], get_pin("TPM_PIN", "PIN: "))
            print(f"enrolled {args[0]} (public key: {a.state / 'keys' / (args[0] + '.pem')})")
        elif cmd == "sign":
            name, f = args
            Path(f + ".sig").write_bytes(a.sign(name, Path(f).read_bytes(), get_pin("TPM_PIN", "PIN: ")))
            print(f"signed -> {f}.sig  (DER ECDSA, ES256)")
        elif cmd == "change-pin":
            a.change_pin(get_pin("TPM_PIN", "Current PIN: "), get_pin("TPM_NEW_PIN", "New PIN: "))
            print("PIN changed for all enrolled TPM keys")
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
