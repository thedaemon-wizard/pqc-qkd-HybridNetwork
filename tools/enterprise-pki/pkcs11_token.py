#!/usr/bin/env python3
"""A PKCS#11 3.2 token, driven through its C interface, for /ca's model of an issuing CA whose key is in a token.

/ca keeps its issuing CA's ML-DSA key in the tab. Its key-in-a-token model (`src/lib/pki/pkcs11Model.ts`) holds the
key instead in a model of a PKCS#11 3.2 token, and this tool runs the same requests against a real one, Kryoptic
(`submodules/kryoptic`), so that the test `src/lib/pki/pkcs11Kryoptic.test.ts` can hold the model to it: the same
return value for every request, and certificates signed inside Kryoptic that pass /ca's checks (VERIFICATION_CHECKLIST
row 4.4h.41). It is the only first-party code that speaks PKCS#11, with that model and that test.

Standard library only: ctypes calls the module's C functions through the version 3.2 function list C_GetInterface
gives, in the order of `struct CK_FUNCTION_LIST_3_2` read from the PKCS#11 3.2 header passed with --header (Kryoptic's,
in the public domain, which SoftHSMv2's run reads too, or wolfPKCS11's own, whose members are function pointers rather
than OASIS's CK_C_ types), so no table of offsets is copied here. A third token, wolfPKCS11 2.2.0, built only by the
CI job wolfssl (`src/lib/pki/pkcs11WolfPkcs11.test.ts`, checklist row 4.4h.94), is asked the same requests. The token
is a fresh one in a temporary directory, made with C_InitToken; nothing outlives the run, unless --dir names a new or
empty directory to keep the token in, for a second consumer of the same token once this one has finished: OpenSSL
4.1.1 through pkcs11-provider in the CI job enterprise-pki (`src/lib/pki/pkcs11Provider.test.ts`, checklist rows
4.4h.62 to 4.4h.64).

One JSON request per line on stdin, one JSON answer per line on stdout. Every answer has "rv", the PKCS#11 return
value by name; requests:

  {"op": "init", "so_pin": "...", "pin": "...", "label": "..."}   a new token, the user logged in
  {"op": "generate", "id": "issuing", "set": "ML-DSA-65", "sign": true}    (or "set": "ML-KEM-768", "decapsulate": true)
                       a key pair, the private key sensitive, not extractable, CKM_ML_DSA its one allowed
                       mechanism; answers both handles, "public" (CKA_VALUE, hex) and the private key's attributes.
                       With "allowed": false the private key's template leaves CKA_ALLOWED_MECHANISMS out, which
                       wolfPKCS11 2.2.0 does not take (its pkcs11WolfPkcs11.test.ts asks both ways)
  {"op": "find", "id": "issuing", "class": "private"}             answers the handle C_FindObjects gives now
  {"op": "sign", "handle": 2, "mechanism": "CKM_ML_DSA", "data": "<hex>"}
  {"op": "get", "handle": 2, "attribute": "CKA_VALUE"}
  {"op": "set", "handle": 2, "attribute": "CKA_EXTRACTABLE", "value": true}
  {"op": "encapsulate", "handle": 1}                               C_EncapsulateKey: the ciphertext, the secret's handle
  {"op": "decapsulate", "handle": 2, "ciphertext": "<hex>"}        C_DecapsulateKey: the shared secret's handle
  {"op": "logout"} / {"op": "login", "pin": "..."} / {"op": "finalize"}
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import sys
import tempfile
from ctypes import POINTER, byref, c_ubyte, c_ulong, c_void_p

CK_ULONG = c_ulong
UNAVAILABLE = (1 << (8 * ctypes.sizeof(CK_ULONG))) - 1

# PKCS#11 3.2 values (pkcs11.h of the OASIS standard; the tool also checks them against the header it is given).
CONST = {
    "CKA_CLASS": 0x0, "CKA_TOKEN": 0x1, "CKA_PRIVATE": 0x2, "CKA_LABEL": 0x3, "CKA_VALUE": 0x11,
    "CKA_KEY_TYPE": 0x100, "CKA_ID": 0x102, "CKA_SENSITIVE": 0x103, "CKA_SIGN": 0x108, "CKA_VERIFY": 0x10A,
    "CKA_EXTRACTABLE": 0x162, "CKA_LOCAL": 0x163, "CKA_NEVER_EXTRACTABLE": 0x164, "CKA_ALWAYS_SENSITIVE": 0x165, "CKA_SEED": 0x637,
    "CKA_PARAMETER_SET": 0x61D, "CKA_ALLOWED_MECHANISMS": 0x40000600,
    "CKO_PUBLIC_KEY": 0x2, "CKO_PRIVATE_KEY": 0x3, "CKK_ML_DSA": 0x4A,
    "CKM_ML_DSA_KEY_PAIR_GEN": 0x1C, "CKM_ML_DSA": 0x1D, "CKM_HASH_ML_DSA_SHA512": 0x26,
    "CKP_ML_DSA_44": 0x1, "CKP_ML_DSA_65": 0x2, "CKP_ML_DSA_87": 0x3,
    "CKU_SO": 0x0, "CKU_USER": 0x1, "CKF_RW_SESSION": 0x2, "CKF_SERIAL_SESSION": 0x4,
    "CKA_ENCAPSULATE": 0x633, "CKA_DECAPSULATE": 0x634, "CKA_VALUE_LEN": 0x161, "CKO_SECRET_KEY": 0x4,
    "CKK_GENERIC_SECRET": 0x10, "CKK_ML_KEM": 0x49, "CKM_ML_KEM_KEY_PAIR_GEN": 0xF, "CKM_ML_KEM": 0x17,
    "CKP_ML_KEM_512": 0x1, "CKP_ML_KEM_768": 0x2, "CKP_ML_KEM_1024": 0x3,
}
BOOLEANS = {"CKA_TOKEN", "CKA_PRIVATE", "CKA_SENSITIVE", "CKA_SIGN", "CKA_VERIFY", "CKA_EXTRACTABLE", "CKA_LOCAL",
            "CKA_NEVER_EXTRACTABLE", "CKA_ALWAYS_SENSITIVE", "CKA_ENCAPSULATE", "CKA_DECAPSULATE"}
PARAMETER_SETS = {"ML-DSA-44": "CKP_ML_DSA_44", "ML-DSA-65": "CKP_ML_DSA_65", "ML-DSA-87": "CKP_ML_DSA_87",
                  "ML-KEM-512": "CKP_ML_KEM_512", "ML-KEM-768": "CKP_ML_KEM_768", "ML-KEM-1024": "CKP_ML_KEM_1024"}
REPORTED = ["CKA_SENSITIVE", "CKA_EXTRACTABLE", "CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL",
            "CKA_SIGN", "CKA_PRIVATE", "CKA_TOKEN"]
REPORTED_KEM = [a if a != "CKA_SIGN" else "CKA_DECAPSULATE" for a in REPORTED]
# The shared secret C_EncapsulateKey and C_DecapsulateKey make: a generic secret the application may read (section
# 6.68.5: the mechanism gives CKA_VALUE, the template the rest), as /ca's CMP then derives its key-encryption key.
SECRET = [("CKA_CLASS", "CKO_SECRET_KEY"), ("CKA_KEY_TYPE", "CKK_GENERIC_SECRET"), ("CKA_TOKEN", False),
          ("CKA_EXTRACTABLE", True), ("CKA_SENSITIVE", False)]


class Attribute(ctypes.Structure):
    _fields_ = [("type", CK_ULONG), ("pValue", c_void_p), ("ulValueLen", CK_ULONG)]


class Mechanism(ctypes.Structure):
    _fields_ = [("mechanism", CK_ULONG), ("pParameter", c_void_p), ("ulParameterLen", CK_ULONG)]


class Version(ctypes.Structure):
    _fields_ = [("major", c_ubyte), ("minor", c_ubyte)]


class Interface(ctypes.Structure):
    _fields_ = [("pInterfaceName", ctypes.c_char_p), ("pFunctionList", c_void_p), ("flags", CK_ULONG)]


ULONG_P, BYTES, ATTRS, MECH = POINTER(CK_ULONG), POINTER(c_ubyte), POINTER(Attribute), POINTER(Mechanism)
# The C prototypes of the functions used (PKCS#11 3.2, section 5): CK_SESSION_HANDLE, CK_SLOT_ID, CK_OBJECT_HANDLE,
# CK_FLAGS and CK_USER_TYPE are CK_ULONG; CK_BBOOL is a byte.
SIGNATURES = {
    "C_Initialize": [c_void_p], "C_Finalize": [c_void_p],
    "C_GetSlotList": [c_ubyte, ULONG_P, ULONG_P],
    "C_InitToken": [CK_ULONG, ctypes.c_char_p, CK_ULONG, ctypes.c_char_p],
    "C_OpenSession": [CK_ULONG, CK_ULONG, c_void_p, c_void_p, ULONG_P], "C_CloseSession": [CK_ULONG],
    "C_Login": [CK_ULONG, CK_ULONG, ctypes.c_char_p, CK_ULONG], "C_Logout": [CK_ULONG],
    "C_InitPIN": [CK_ULONG, ctypes.c_char_p, CK_ULONG],
    "C_GenerateKeyPair": [CK_ULONG, MECH, ATTRS, CK_ULONG, ATTRS, CK_ULONG, ULONG_P, ULONG_P],
    "C_GetAttributeValue": [CK_ULONG, CK_ULONG, ATTRS, CK_ULONG],
    "C_SetAttributeValue": [CK_ULONG, CK_ULONG, ATTRS, CK_ULONG],
    "C_SignInit": [CK_ULONG, MECH, CK_ULONG], "C_Sign": [CK_ULONG, BYTES, CK_ULONG, BYTES, ULONG_P],
    "C_FindObjectsInit": [CK_ULONG, ATTRS, CK_ULONG], "C_FindObjects": [CK_ULONG, ULONG_P, CK_ULONG, ULONG_P],
    "C_FindObjectsFinal": [CK_ULONG],
    "C_EncapsulateKey": [CK_ULONG, MECH, CK_ULONG, ATTRS, CK_ULONG, BYTES, ULONG_P, ULONG_P],
    "C_DecapsulateKey": [CK_ULONG, MECH, CK_ULONG, ATTRS, CK_ULONG, BYTES, CK_ULONG, ULONG_P],
}


def read_header(path: str) -> tuple[list[str], dict[str, int]]:
    """The member names of `struct CK_FUNCTION_LIST_3_2`, in order, and the header's CKR_ names and values.

    Its members are OASIS's `CK_C_x C_x;` or, in wolfPKCS11's header, function pointers `CK_RV (*C_x)(...);`; one
    form or the other, not both.
    """
    text = open(path, encoding="utf-8").read()
    body = re.search(r"struct CK_FUNCTION_LIST_3_2 \{(.*?)\};", text, re.S)
    if not body:
        raise SystemExit(f"{path}: no struct CK_FUNCTION_LIST_3_2")
    typed = re.findall(r"CK_(C_\w+)\s+(C_\w+);", body.group(1))
    pointers = re.findall(r"\(\s*\*\s*(C_\w+)\s*\)\s*\(", body.group(1))
    if typed and pointers:
        raise SystemExit(f"{path}: the function list mixes CK_C_x C_x; members and function pointers")
    if pointers:
        names = [(n, n) for n in pointers]
    else:
        names = typed
    if not names or any(a != b for a, b in names):
        raise SystemExit(f"{path}: the function list is neither CK_C_x C_x; members nor function pointers")
    defines = {m.group(1): int(m.group(2), 0) for m in re.finditer(r"#define\s+(CK[A-Z]_\w+)\s+(0x[0-9A-Fa-f]+|\d+)UL?\b", text)}
    for name, value in CONST.items():
        if name in defines and defines[name] != value:
            raise SystemExit(f"{path}: {name} is {defines[name]:#x} there, {value:#x} here")
    return [b for _, b in names], {k: v for k, v in defines.items() if k.startswith("CKR_")}


class Token:
    def __init__(self, module: str, header: str, directory: str):
        names, ckr = read_header(header)
        self.ckr_name = {v: k for k, v in sorted(ckr.items(), reverse=True)}
        self.dir = directory
        # A fresh token for whichever module this is: Kryoptic reads KRYOPTIC_CONF, SoftHSMv2 reads SOFTHSM2_CONF,
        # wolfPKCS11 WOLFPKCS11_TOKEN_PATH.
        conf = os.path.join(directory, "kryoptic.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(f'[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "{os.path.join(directory, "token.sql")}"\n')
        os.environ["KRYOPTIC_CONF"] = conf
        tokens = os.path.join(directory, "softhsm-tokens")
        os.mkdir(tokens)
        conf = os.path.join(directory, "softhsm2.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\n")
        os.environ["SOFTHSM2_CONF"] = conf
        # wolfPKCS11 keeps its token's files in the directory WOLFPKCS11_TOKEN_PATH names.
        store = os.path.join(directory, "wolfpkcs11-store")
        os.mkdir(store)
        os.environ["WOLFPKCS11_TOKEN_PATH"] = store
        lib = ctypes.CDLL(module)

        class FunctionList(ctypes.Structure):
            _fields_ = [("version", Version)] + [(n, c_void_p) for n in names]

        # C_GetInterface (section 5.4.6) for the "PKCS 11" interface at version 3.2, whose function list has
        # C_EncapsulateKey and C_DecapsulateKey (section 5.18.8 and 5.18.9) after the 2.40 and 3.0 functions.
        get_interface = lib.C_GetInterface
        get_interface.restype = CK_ULONG
        get_interface.argtypes = [ctypes.c_char_p, POINTER(Version), POINTER(POINTER(Interface)), CK_ULONG]
        found = POINTER(Interface)()
        self.check("C_GetInterface", get_interface(b"PKCS 11", byref(Version(3, 2)), byref(found), 0))
        self.table = ctypes.cast(found.contents.pFunctionList, POINTER(FunctionList)).contents
        if (self.table.version.major, self.table.version.minor) != (3, 2):
            raise RuntimeError(f"C_GetInterface gave a version {self.table.version.major}.{self.table.version.minor} list")
        self.session = CK_ULONG(0)
        self.slot = CK_ULONG(0)

    def call(self, name: str, *args) -> int:
        f = ctypes.cast(getattr(self.table, name), ctypes.CFUNCTYPE(CK_ULONG, *SIGNATURES[name]))
        return int(f(*args))

    def name(self, rv: int) -> str:
        return self.ckr_name.get(rv, f"{rv:#x}")

    def check(self, what: str, rv: int) -> None:
        if rv != 0:
            raise RuntimeError(f"{what}: {self.name(rv)}")

    # -- requests -------------------------------------------------------------------------------------------

    def init(self, so_pin: str, pin: str, label: str) -> dict:
        self.check("C_Initialize", self.call("C_Initialize", None))
        count = CK_ULONG(0)
        self.check("C_GetSlotList", self.call("C_GetSlotList", 1, None, byref(count)))
        slots = (CK_ULONG * count.value)()
        self.check("C_GetSlotList", self.call("C_GetSlotList", 1, slots, byref(count)))
        self.slot = CK_ULONG(slots[0])
        so = so_pin.encode()
        padded = label.encode().ljust(32, b" ")[:32]
        self.check("C_InitToken", self.call("C_InitToken", self.slot, ctypes.c_char_p(so), CK_ULONG(len(so)),
                                            ctypes.c_char_p(padded)))
        flags = CK_ULONG(CONST["CKF_RW_SESSION"] | CONST["CKF_SERIAL_SESSION"])
        self.check("C_OpenSession", self.call("C_OpenSession", self.slot, flags, None, None, byref(self.session)))
        self.check("C_Login SO", self.login_as("CKU_SO", so_pin))
        user = pin.encode()
        self.check("C_InitPIN", self.call("C_InitPIN", self.session, ctypes.c_char_p(user), CK_ULONG(len(user))))
        self.check("C_Logout", self.call("C_Logout", self.session))
        return {"rv": self.name(self.login_as("CKU_USER", pin))}

    def login_as(self, who: str, pin: str) -> int:
        p = pin.encode()
        return self.call("C_Login", self.session, CK_ULONG(CONST[who]), ctypes.c_char_p(p), CK_ULONG(len(p)))

    def template(self, pairs: list[tuple[str, object]]):
        keep = []
        arr = (Attribute * len(pairs))()
        for i, (name, value) in enumerate(pairs):
            if isinstance(value, str) and value in CONST:
                value = CONST[value]
            if isinstance(value, bool):
                buf = (c_ubyte * 1)(1 if value else 0)
            elif isinstance(value, int):
                buf = (CK_ULONG * 1)(value)
            elif isinstance(value, list):
                buf = (CK_ULONG * len(value))(*value)
            else:
                raw = value if isinstance(value, bytes) else str(value).encode()
                buf = (c_ubyte * len(raw)).from_buffer_copy(raw)
            keep.append(buf)
            arr[i].type = CONST[name]
            arr[i].pValue = ctypes.cast(buf, c_void_p)
            arr[i].ulValueLen = ctypes.sizeof(buf)
        return arr, keep

    def generate(self, key_id: str, parameter_set: str, sign: bool, decapsulate: bool = True,
                 allowed: bool = True) -> dict:
        kem = parameter_set.startswith("ML-KEM")
        use, mechanism = ("CKA_DECAPSULATE", "CKM_ML_KEM") if kem else ("CKA_SIGN", "CKM_ML_DSA")
        pub, keep1 = self.template([("CKA_TOKEN", True), ("CKA_ENCAPSULATE" if kem else "CKA_VERIFY", True),
                                    ("CKA_ID", key_id.encode()), ("CKA_LABEL", key_id),
                                    ("CKA_PARAMETER_SET", CONST[PARAMETER_SETS[parameter_set]])])
        priv, keep2 = self.template([("CKA_TOKEN", True), ("CKA_PRIVATE", True), ("CKA_SENSITIVE", True),
                                     ("CKA_EXTRACTABLE", False), (use, decapsulate if kem else sign), ("CKA_ID", key_id.encode()),
                                     ("CKA_LABEL", key_id)]
                                    + ([("CKA_ALLOWED_MECHANISMS", [CONST[mechanism]])] if allowed else []))
        mech = Mechanism(CONST["CKM_ML_KEM_KEY_PAIR_GEN" if kem else "CKM_ML_DSA_KEY_PAIR_GEN"], None, 0)
        hpub, hpriv = CK_ULONG(0), CK_ULONG(0)
        rv = self.call("C_GenerateKeyPair", self.session, byref(mech), pub, CK_ULONG(len(pub)), priv,
                       CK_ULONG(len(priv)), byref(hpub), byref(hpriv))
        del keep1, keep2
        if rv:
            return {"rv": self.name(rv)}
        value = self.attribute(hpub.value, "CKA_VALUE")
        attrs = {a: self.attribute(hpriv.value, a) for a in (REPORTED_KEM if kem else REPORTED)}
        return {"rv": "CKR_OK", "public_handle": hpub.value, "private_handle": hpriv.value, "public": value["value"],
                "attributes": {a: v.get("value", v["rv"]) for a, v in attrs.items()}}

    def find(self, key_id: str, cls: str) -> dict:
        arr, keep = self.template([("CKA_CLASS", CONST["CKO_PRIVATE_KEY" if cls == "private" else "CKO_PUBLIC_KEY"]),
                                   ("CKA_ID", key_id.encode())])
        rv = self.call("C_FindObjectsInit", self.session, arr, CK_ULONG(2))
        if rv:
            return {"rv": self.name(rv)}
        found, count = (CK_ULONG * 4)(), CK_ULONG(0)
        rv = self.call("C_FindObjects", self.session, found, CK_ULONG(4), byref(count))
        self.call("C_FindObjectsFinal", self.session)
        del keep
        return {"rv": self.name(rv), "handles": [found[i] for i in range(count.value)]}

    def attribute(self, handle: int, name: str) -> dict:
        a = (Attribute * 1)()
        a[0].type, a[0].pValue, a[0].ulValueLen = CONST[name], None, 0
        rv = self.call("C_GetAttributeValue", self.session, CK_ULONG(handle), a, CK_ULONG(1))
        if rv:
            return {"rv": self.name(rv), "length": "unavailable" if a[0].ulValueLen == UNAVAILABLE else a[0].ulValueLen}
        buf = (c_ubyte * a[0].ulValueLen)()
        a[0].pValue = ctypes.cast(buf, c_void_p)
        rv = self.call("C_GetAttributeValue", self.session, CK_ULONG(handle), a, CK_ULONG(1))
        if rv:
            return {"rv": self.name(rv)}
        raw = bytes(buf)
        return {"rv": "CKR_OK", "value": bool(raw[0]) if name in BOOLEANS else raw.hex()}

    def sign(self, handle: int, mechanism: str, data: bytes) -> dict:
        mech = Mechanism(CONST[mechanism], None, 0)
        rv = self.call("C_SignInit", self.session, byref(mech), CK_ULONG(handle))
        if rv:
            return {"rv": self.name(rv)}
        size = CK_ULONG(0)
        msg = (c_ubyte * len(data)).from_buffer_copy(data) if data else (c_ubyte * 1)()
        rv = self.call("C_Sign", self.session, msg, CK_ULONG(len(data)), None, byref(size))
        if rv:
            return {"rv": self.name(rv)}
        out = (c_ubyte * size.value)()
        rv = self.call("C_Sign", self.session, msg, CK_ULONG(len(data)), out, byref(size))
        return {"rv": self.name(rv), **({"signature": bytes(out)[: size.value].hex()} if rv == 0 else {})}

    def encapsulate(self, handle: int) -> dict:
        """C_EncapsulateKey with CKM_ML_KEM (section 5.18.8): the ciphertext, and the handle of the shared secret."""
        mech = Mechanism(CONST["CKM_ML_KEM"], None, 0)
        arr, keep = self.template(SECRET)
        size, key = CK_ULONG(0), CK_ULONG(0)
        rv = self.call("C_EncapsulateKey", self.session, byref(mech), CK_ULONG(handle), arr, CK_ULONG(len(SECRET)), None,
                       byref(size), byref(key))
        if rv:
            return {"rv": self.name(rv)}
        out = (c_ubyte * size.value)()
        rv = self.call("C_EncapsulateKey", self.session, byref(mech), CK_ULONG(handle), arr, CK_ULONG(len(SECRET)), out,
                       byref(size), byref(key))
        del keep
        if rv:
            return {"rv": self.name(rv)}
        return {"rv": "CKR_OK", "ciphertext": bytes(out)[: size.value].hex(), "handle": key.value}

    def decapsulate(self, handle: int, ciphertext: bytes) -> dict:
        """C_DecapsulateKey with CKM_ML_KEM (section 5.18.9): the handle of the shared secret."""
        mech = Mechanism(CONST["CKM_ML_KEM"], None, 0)
        arr, keep = self.template(SECRET)
        ct = (c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext) if ciphertext else (c_ubyte * 1)()
        key = CK_ULONG(0)
        rv = self.call("C_DecapsulateKey", self.session, byref(mech), CK_ULONG(handle), arr, CK_ULONG(len(SECRET)), ct,
                       CK_ULONG(len(ciphertext)), byref(key))
        del keep
        return {"rv": self.name(rv), **({"handle": key.value} if rv == 0 else {})}

    def set_attribute(self, handle: int, name: str, value: object) -> dict:
        arr, keep = self.template([(name, value)])
        rv = self.call("C_SetAttributeValue", self.session, CK_ULONG(handle), arr, CK_ULONG(1))
        del keep
        return {"rv": self.name(rv)}

    def answer(self, req: dict) -> dict:
        op = req.get("op")
        if op == "init":
            return self.init(req["so_pin"], req["pin"], req.get("label", "lab issuing CA"))
        if op == "generate":
            return self.generate(req["id"], req["set"], req.get("sign", True), req.get("decapsulate", True),
                                 req.get("allowed", True))
        if op == "encapsulate":
            return self.encapsulate(req["handle"])
        if op == "decapsulate":
            return self.decapsulate(req["handle"], bytes.fromhex(req["ciphertext"]))
        if op == "find":
            return self.find(req["id"], req["class"])
        if op == "sign":
            return self.sign(req["handle"], req.get("mechanism", "CKM_ML_DSA"), bytes.fromhex(req["data"]))
        if op == "get":
            return self.attribute(req["handle"], req["attribute"])
        if op == "set":
            return self.set_attribute(req["handle"], req["attribute"], req["value"])
        if op == "logout":
            return {"rv": self.name(self.call("C_Logout", self.session))}
        if op == "login":
            return {"rv": self.name(self.login_as("CKU_USER", req["pin"]))}
        if op == "finalize":
            self.call("C_CloseSession", self.session)
            return {"rv": self.name(self.call("C_Finalize", None))}
        return {"rv": "unknown op", "op": op}


def serve(token: Token) -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            out = token.answer(json.loads(line))
        except Exception as e:  # noqa: BLE001 -- the answer names the failure; the caller decides
            out = {"rv": "error", "error": str(e)}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--module", required=True, help="the PKCS#11 module, e.g. libkryoptic_pkcs11.so")
    ap.add_argument("--header", required=True, help="the PKCS#11 3.2 pkcs11.h the module was built with")
    ap.add_argument("--dir", help="a new or empty directory to make the token in and keep it in after the run (its "
                                  "kryoptic.conf names it to Kryoptic); by default a temporary one, removed at the end")
    args = ap.parse_args()
    if args.dir:
        os.makedirs(args.dir, exist_ok=True)
        if os.listdir(args.dir):
            raise SystemExit(f"{args.dir}: not empty, and the token must be a fresh one")
        return serve(Token(args.module, args.header, args.dir))
    with tempfile.TemporaryDirectory(prefix="pkcs11-token-") as directory:
        return serve(Token(args.module, args.header, directory))


if __name__ == "__main__":
    raise SystemExit(main())
