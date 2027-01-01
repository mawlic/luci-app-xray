#!/usr/bin/env python3
"""Build router geosite.dat from runetfreedom upstream:
prune vendor-blocked domains from CATEGORY-ADS-ALL, keep only routed categories.
Usage: geosite_build.py <in.dat> <out.dat> <out.categories.txt>"""
import sys, hashlib

PRUNE_IN_ADS = [
    "brightdata.com",  # Hermes scraping behind this router
    # Honor/Huawei vendor family: upstream 2027-01-01 moved hicloud/dbankcdn/huawei into
    # CATEGORY-ADS-ALL; suffix-prune unblocks the whole family (incl. future subdomains).
    # Telemetry hosts (adx-dre, metrics-dra) come along - acceptable, same as a normal network.
    "hicloud.com", "dbankcdn.com", "dbankcdn.cn",
    "huawei.com", "hihonor.com", "hihonorcloud.com", "hihonorcdn.com",
    "grs.hicloud.com", "data.hicloud.com", "logservice.hicloud.com",
    "logbak.hicloud.com", "cs02-pps-drcn.dbankcdn.com",  # Honor AppMarket bootstrap/CDN (explicit)
]
# canonical LOWERCASE names as referenced by the xray config (geosite:<name>)
KEEP_CATEGORIES = [
    "category-ru", "ru-available-only-inside", "cn", "xiaomi",
    "yandex", "category-ads-all", "category-ip-geo-detect",
    # Huawei/Honor vendor categories: kept so geosite:huawei / geosite:honor /
    # geosite:huaweicloud can be referenced from luci bypassed_domain_rules
    # whenever the user decides to route the vendor family to RU directly.
    "huawei", "huaweicloud", "honor",
]
# the ads group in upstream dat is named CATEGORY-ADS-ALL (uppercase); match case-insensitively
TARGET_GROUP = "category-ads-all"

def varint(buf, off):
    r = 0; sh = 0
    while True:
        b = buf[off]; off += 1
        r |= (b & 0x7F) << sh
        if not b & 0x80:
            return r, off
        sh += 7

def w_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F; v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)

def parse_fields(buf):
    off = 0; fields = []
    while off < len(buf):
        key, off = varint(buf, off)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, off = varint(buf, off); fields.append((f, wt, v))
        elif wt == 1:
            fields.append((f, wt, buf[off:off+8])); off += 8
        elif wt == 2:
            l, off = varint(buf, off); fields.append((f, wt, buf[off:off+l])); off += l
        elif wt == 5:
            fields.append((f, wt, buf[off:off+4])); off += 4
        else:
            raise ValueError(f"wire type {wt}")
    return fields

def pruned(value):
    return any(value == d or value.endswith("." + d) for d in PRUNE_IN_ADS)

def main():
    src, dst, cats = sys.argv[1], sys.argv[2], sys.argv[3]
    data = open(src, "rb").read()
    sites = []; off = 0
    while off < len(data):
        key, off = varint(data, off)
        f, wt = key >> 3, key & 7
        assert f == 1 and wt == 2, f"unexpected top-level field {f}/{wt} at {off}"
        l, off = varint(data, off)
        sites.append(data[off:off+l]); off += l
    keep_lower = {c.lower() for c in KEEP_CATEGORIES}
    out = bytearray(); kept = []; removed = []
    for site in sites:
        cc = None; domains = []
        for f, wt, v in parse_fields(site):
            if f == 1 and wt == 2: cc = v.decode()
            elif f == 2 and wt == 2: domains.append(v)
        if cc is None or cc.lower() not in keep_lower:
            continue
        kept.append(cc.lower())
        if cc.lower() != TARGET_GROUP:
            out += bytes([0x0A]) + w_varint(len(site)) + site
            continue
        body = bytearray()
        body += bytes([0x0A]) + w_varint(len(cc)) + cc.encode()
        for dm in domains:
            val = None
            for f, wt, v in parse_fields(dm):
                if f == 2 and wt == 2: val = v.decode()
            if val and pruned(val):
                removed.append(val)
            else:
                body += bytes([0x12]) + w_varint(len(dm)) + dm
        out += bytes([0x0A]) + w_varint(len(body)) + body
    missing = keep_lower - set(kept)
    assert not missing, f"categories missing in upstream: {missing}"
    for d in PRUNE_IN_ADS:
        if d.encode() in out:
            print(f"WARNING: pruned domain string still present: {d}")
    open(dst, "wb").write(out)
    open(cats, "w").write("\n".join(sorted(set(kept))) + "\n")
    print(f"kept_categories={len(set(kept))} removed={len(removed)} in_bytes={len(data)} out_bytes={len(out)} sha256={hashlib.sha256(out).hexdigest()}")
    for d in sorted(set(removed)):
        print(f"  pruned: {d}")

if __name__ == "__main__":
    main()
