"""Just enough X.509 to answer `openssl x509` about a real certificate.

The fields OpenSSL 3.5.9 prints for -subject, -issuer, -serial, -dates,
-fingerprint, -hash, -subject_hash_old, -email, -ocsp_uri, -modulus and
-pubkey, read from the DER the way OpenSSL reads them: names in the
certificate's own RDN order, the subject hash over the canonical
encoding (x509_name_canon: UTF-8, ASCII lowercased, whitespace
collapsed, the SETs without the outer SEQUENCE), the old hash over the
Name's DER with MD5. Checked against VM 940's store: every subject,
issuer, serial, date, fingerprint and hash of its 148 roots.
"""
import base64
import calendar
import hashlib
import re
import time

# OpenSSL's short names for the attributes roots use.
_ATTR = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber",
    "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
    "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode",
    "2.5.4.42": "GN", "2.5.4.43": "initials", "2.5.4.46": "dnQualifier",
    "2.5.4.65": "pseudonym", "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "0.9.2342.19200300.100.1.1": "UID",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
    "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL",
}
# Universal string tags the canonical form converts to UTF8String.
_CANON = {0x0c, 0x13, 0x14, 0x16, 0x1a, 0x1c, 0x1e}


class Error(ValueError):
    pass


def _tlv(b, i):
    """(tag, content start, content end) of the element at i."""
    if i + 2 > len(b):
        raise Error("truncated")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if not n or n > 4 or i + n > len(b):
            raise Error("bad length")
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        raise Error("truncated")
    return tag, i, i + ln


def _children(b, s, e):
    out = []
    while s < e:
        t, cs, ce = _tlv(b, s)
        out.append((t, cs, ce, s))
        s = ce
    return out


def _oid(raw):
    first = raw[0]
    parts = [str(min(first // 40, 2)), str(first - 40 * min(first // 40, 2))]
    v = 0
    for c in raw[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(str(v))
            v = 0
    return ".".join(parts)


def _text(tag, raw):
    if tag == 0x1e:
        return raw.decode("utf-16-be", "replace")
    if tag == 0x1c:
        return raw.decode("utf-32-be", "replace")
    if tag == 0x0c:
        return raw.decode("utf-8", "replace")
    # PrintableString, IA5String, T61String (as Latin-1, which is what
    # OpenSSL's UTF-8 conversion makes of it).
    return raw.decode("latin-1")


def _name(b, s, e):
    """[[(short name, value text, tag, raw value, oid)]] per RDN."""
    rdns = []
    for t, cs, ce, _st in _children(b, s, e):
        rdn = []
        for t2, cs2, ce2, _st2 in _children(b, cs, ce):
            (ot, ocs, oce, ost), (vt, vcs, vce, vst) = \
                _children(b, cs2, ce2)[:2]
            oid = _oid(b[ocs:oce])
            rdn.append((_ATTR.get(oid, oid), _text(vt, b[vcs:vce]), vt,
                        b[vcs:vce], b[ost:oce]))
        rdns.append(rdn)
    return rdns


def _time(tag, raw):
    s = raw.decode("ascii")
    if tag == 0x17:                       # UTCTime YYMMDDHHMMSSZ
        yy = int(s[:2])
        s = ("19" if yy >= 50 else "20") + s
    return calendar.timegm(time.strptime(s[:14], "%Y%m%d%H%M%S"))


def parse(der):
    """The fields of one DER certificate."""
    t, cs, ce = _tlv(der, 0)
    if t != 0x30:
        raise Error("not a certificate")
    tbs_t, tcs, tce, tst = _children(der, cs, ce)[0]
    f = _children(der, tcs, tce)
    if f[0][0] == 0xA0:
        version = der[f[0][2] - 1] + 1
        f = f[1:]
    else:
        version = 1
    serial = int.from_bytes(der[f[0][1]:f[0][2]], "big", signed=True)
    issuer = _name(der, f[2][1], f[2][2])
    vb, va = _children(der, f[3][1], f[3][2])[:2]
    subject = _name(der, f[4][1], f[4][2])
    spki = der[f[5][3]:f[5][2]]
    alg = _children(der, f[5][1], f[5][2])[0]
    key_oid = _oid(der[_children(der, alg[1], alg[2])[0][1]:
                       _children(der, alg[1], alg[2])[0][2]])
    exts = {}
    for t2, c2s, c2e, _s in f[6:]:
        if t2 == 0xA3:
            seq = _children(der, c2s, c2e)[0]
            for _t, xs, xe, _x in _children(der, seq[1], seq[2]):
                parts = _children(der, xs, xe)
                oid = _oid(der[parts[0][1]:parts[0][2]])
                exts[oid] = der[parts[-1][1]:parts[-1][2]]
    return {
        "der": der, "version": version, "serial": serial,
        "issuer": issuer, "subject": subject,
        "issuer_der": der[f[2][3]:f[2][2]], "subject_der": der[f[4][3]:f[4][2]],
        "not_before": _time(vb[0], der[vb[1]:vb[2]]),
        "not_after": _time(va[0], der[va[1]:va[2]]),
        "spki": spki, "key_oid": key_oid, "exts": exts,
    }


def pem_blocks(data):
    """The DER of every CERTIFICATE block in a PEM text, in order."""
    out = []
    for m in re.finditer(rb"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----"
                         rb"(.*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----",
                         data, re.S):
        try:
            out.append(base64.b64decode(re.sub(rb"\s+", b"", m.group(1)),
                                        validate=True))
        except Exception:                                 # noqa: BLE001
            continue
    return out


def pem(der, label="CERTIFICATE"):
    b = base64.b64encode(der).decode("ascii")
    return ("-----BEGIN %s-----\n" % label
            + "".join(b[i:i + 64] + "\n" for i in range(0, len(b), 64))
            + "-----END %s-----\n" % label)


def _esc2253(v, first, last):
    out = []
    for i, ch in enumerate(v):
        if ch in ',+"\\<>;' or (ch == "#" and i == 0) or \
                (ch == " " and (i == 0 or i == len(v) - 1)):
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _esc_bytes(v):
    """oneline's and RFC2253's escaping of what is not ASCII: \\XX per
    UTF-8 byte."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F else
                   "".join("\\%02X" % b for b in ch.encode("utf-8"))
                   for ch in v)


def name_text(rdns, style="default"):
    """A Name as `openssl x509 -subject` prints it.

    default  C=US, O=Internet Security Research Group, CN=ISRG Root X1
             (OpenSSL 3's: forward order, UTF-8, nothing escaped --
             "O=Entrust, Inc." keeps its comma)
    oneline  C = US, O = ..., CN = ...      (non-ASCII as \\XX)
    RFC2253  CN=ISRG Root X1,O=...,C=US    (reversed, \\XX)
    """
    if style == "RFC2253":
        parts = ["+".join("%s=%s" % (k, _esc_bytes(_esc2253(v, 0, 0)))
                          for k, v, *_r in rdn) for rdn in reversed(rdns)]
        return ",".join(parts)
    if style == "oneline":
        return ", ".join(" + ".join("%s = %s" % (k, _esc_bytes(v))
                                    for k, v, *_r in rdn) for rdn in rdns)
    return ", ".join(" + ".join("%s=%s" % (k, v) for k, v, *_r in rdn)
                     for rdn in rdns)


def _canon_value(tag, raw):
    s = _text(tag, raw).encode("utf-8")
    s = re.sub(rb"[ \t\n\v\f\r]+", b" ", s).strip(b" \t\n\v\f\r")
    return bytes(c + 32 if 65 <= c <= 90 else c for c in s)


def _der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _wrap(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def name_hash(rdns):
    """X509_NAME_hash: SHA-1 over the canonical encoding, the first four
    bytes as a little-endian word."""
    canon = b""
    for rdn in rdns:
        ents = []
        for _k, _v, tag, raw, oid_der in rdn:
            val = _wrap(0x0c, _canon_value(tag, raw)) if tag in _CANON \
                else _wrap(tag, raw)
            ents.append(_wrap(0x30, oid_der + val))
        canon += _wrap(0x31, b"".join(sorted(ents)))
    d = hashlib.sha1(canon).digest()
    return "%08x" % int.from_bytes(d[:4], "little")


def name_hash_old(name_der):
    d = hashlib.md5(name_der).digest()
    return "%08x" % int.from_bytes(d[:4], "little")


def serial_hex(n):
    """Byte by byte, so an even number of digits: 0DD3E3BC6CF96BB1."""
    h = "%X" % abs(n)
    h = ("0" + h) if len(h) % 2 else h
    return ("-" + h) if n < 0 else h


def fingerprint(der, digest="sha1"):
    h = hashlib.new(digest, der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def asn1_time(t):
    return time.strftime("%b %e %H:%M:%S %Y GMT", time.gmtime(t))


def modulus(c):
    """The RSA modulus in hex, or None for another key type."""
    if c["key_oid"] != "1.2.840.113549.1.1.1":
        return None
    spki = c["spki"]
    _t, s, e = _tlv(spki, 0)
    kids = _children(spki, s, e)
    bits = spki[kids[1][1] + 1:kids[1][2]]
    _t2, s2, e2 = _tlv(bits, 0)
    n_t, ns, ne, _ = _children(bits, s2, e2)[0]
    return bits[ns:ne].lstrip(b"\x00").hex().upper()


def emails(c):
    out = [v for rdn in c["subject"] for k, v, *_r in rdn
           if k == "emailAddress"]
    san = c["exts"].get("2.5.29.17")
    if san:
        try:
            _t, s, e = _tlv(san, 0)
            out += [san[cs:ce].decode("latin-1")
                    for t, cs, ce, _ in _children(san, s, e) if t == 0x81]
        except Error:
            pass
    seen = []
    for x in out:
        if x not in seen:
            seen.append(x)
    return seen


def ocsp_uris(c):
    aia = c["exts"].get("1.3.6.1.5.5.7.1.1")
    out = []
    if aia:
        try:
            _t, s, e = _tlv(aia, 0)
            for _t2, cs, ce, _ in _children(aia, s, e):
                m, loc = _children(aia, cs, ce)[:2]
                if _oid(aia[m[1]:m[2]]) == "1.3.6.1.5.5.7.48.1" and \
                        loc[0] == 0x86:
                    out.append(aia[loc[1]:loc[2]].decode("latin-1"))
        except Error:
            pass
    return out
