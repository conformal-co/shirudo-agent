# Cuts the fetched documents down to test fixtures. Usage: cut.py RAW OUT
# A document that is not in RAW is left as it is in OUT.
import json, sys, os
raw, out = sys.argv[1], sys.argv[2]

def have(name):
    return os.path.exists(os.path.join(raw, name))

def dump(name, d):
    p = os.path.join(out, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        json.dump(d, f, indent=1, sort_keys=True)
        f.write('\n')

def osv(r):
    for a in r.get('affected', []):
        a.pop('versions', None)
        (a.get('ecosystem_specific') or {}).pop('binaries', None)
    return r

for i in [] if not have('osv-CVE-2026-101917.json') else ('CVE-2026-101917', 'DEBIAN-CVE-2026-101917', 'PYSEC-2026-4140', 'DEBIAN-CVE-2024-1086'):
    dump('osv/vulns/%s.json' % i, osv(json.load(open('%s/osv-%s.json' % (raw, i)))))

def query(src, dst, keep):
    if not have(src):
        return
    d = json.load(open(os.path.join(raw, src)))
    d['vulns'] = [osv(r) for r in d['vulns'] if r['id'] in keep]
    assert len(d['vulns']) == len(keep)
    for r in d['vulns']:
        r.pop('details', None)
        r.pop('references', None)
    dump(dst, d)

query('q-AlmaLinux9-1.json', 'osv/query/AlmaLinux-9_kernel.json', ('ALSA-2024:2394', 'ALSA-2024:3619'))
query('q-RockyLinux9-1.json', 'osv/query/Rocky-Linux-9_kernel.json', ('RLSA-2024:2758', 'RLSA-2024:3619'))

def vex(src, dst, extra, names=('kernel', 'kernel-rt')):
    if not have(src):
        return
    d = json.load(open(os.path.join(raw, src)))
    pt = d['product_tree']
    purl = {}
    def walk(bs):
        for b in bs:
            if 'product' in b:
                purl[b['product']['product_id']] = b['product'].get('product_identification_helper', {}).get('purl', '')
            walk(b.get('branches', []))
    walk(pt['branches'])
    rel = {r['full_product_name']['product_id']: r for r in pt['relationships']}
    v = d['vulnerabilities'][0]
    keep = set(extra)
    for ids in v['product_status'].values():
        for i in ids:
            comp = rel[i]['product_reference'] if i in rel else ''
            p = purl.get(comp, '')
            name = p.split('@')[0].split('?')[0]
            if (('arch=src' in p and (names == ('kernel', 'kernel-rt') or name[len('pkg:rpm/redhat/'):] in names))
                    or name[len('pkg:rpm/redhat/'):] in names):
                keep.add(i)
    missing = keep - set(i for ids in v['product_status'].values() for i in ids)
    assert not missing, missing
    used = set()
    for i in keep:
        used.add(rel[i]['product_reference'])
        used.add(rel[i]['relates_to_product_reference'])
    pt['relationships'] = [r for r in pt['relationships'] if r['full_product_name']['product_id'] in keep]
    def prune(bs):
        o = []
        for b in bs:
            if 'branches' in b:
                b['branches'] = prune(b['branches'])
                if not b['branches']:
                    continue
            elif b['product']['product_id'] not in used:
                continue
            o.append(b)
        return o
    pt['branches'] = prune(pt['branches'])
    for k in list(v['product_status']):
        v['product_status'][k] = [i for i in v['product_status'][k] if i in keep]
    for k in ('flags', 'remediations', 'threats', 'scores'):
        o = []
        for x in v.get(k, []):
            key = 'products' if 'products' in x else 'product_ids'
            if key in x:
                x[key] = [i for i in x[key] if i in keep]
                if not x[key]:
                    continue
            o.append(x)
        if k in v:
            v[k] = o
    dump(dst, d)

vex('vex-14040.json', 'redhat/vex/cve-2024-14040.json', [])
vex('vex-1086.json', 'redhat/vex/cve-2024-1086.json', [
    'AppStream-9.2.0.Z.EUS:kernel-doc-0:5.14.0-284.55.1.el9_2.noarch',
    'BaseOS-9.4.0.GA:kernel-core-0:5.14.0-427.13.1.el9_4.x86_64',
    'BaseOS-9.4.0.GA:bpftool-0:7.3.0-427.13.1.el9_4.x86_64',
    '8Base-RHOL-5.7:openshift-logging/cluster-logging-rhel8-operator@sha256:2c8e5b01f778d0c79cd5dd94476fca3c67f540c234735c9511c5a84fc08aab99_ppc64le',
])
vex('vex-7347.json', 'redhat/vex/cve-2024-7347.json', [], names=('nginx',))
vex('vex-39702.json', 'redhat/vex/cve-2025-39702.json', [])

# Ubuntu, fetched on 2026-12-03: the OSV record of CVE-2026-31431 cut to
# the kernels named below, and the VEX document cut to the source
# packages and to two binary packages of linux in 26.04, which the
# converter has to leave out. Statements keep their status fields.
ubuntu_kernels = ('linux', 'linux-nvidia', 'linux-aws', 'linux-hwe-6.17', 'linux-hwe-7.0', 'linux-aws-7.0')
if have('osv-UBUNTU-CVE-2026-31431.json'):
    d = osv(json.load(open(os.path.join(raw, 'osv-UBUNTU-CVE-2026-31431.json'))))
    d['affected'] = [a for a in d['affected'] if a['package']['name'] in ubuntu_kernels]
    d.pop('details', None)
    d.pop('references', None)
    dump('osv/vulns/UBUNTU-CVE-2026-31431.json', d)
if have('ubuntu-vex-CVE-2026-31431.json'):
    d = json.load(open(os.path.join(raw, 'ubuntu-vex-CVE-2026-31431.json')))
    binaries = ('pkg:deb/ubuntu/bpftool@7.7.0+7.0.0-44.44?arch=amd64&distro=resolute',
                'pkg:deb/ubuntu/linux-headers-7.0.0-44@7.0.0-44.44?arch=amd64&distro=resolute')
    for s in d['statements']:
        s['vulnerability'] = {'name': s['vulnerability']['name']}
        s['products'] = [p for p in s['products'] if 'arch=source' in p['@id'] or p['@id'] in binaries]
    dump('ubuntu/vex/CVE-2026-31431.json', d)

# Debian's security tracker, fetched on 2026-12-03 (92 MiB): the issues
# below kept, of each its releases' status and fixed_version, and the
# OSV record of one of them.
tracker_keep = {
    'linux': ('CVE-2026-31431', 'CVE-2025-21632', 'CVE-2025-21717', 'CVE-2024-14040', 'CVE-2024-1086',
              'TEMP-0000000-19B927'),
    'glibc': ('CVE-2025-0577',),
    'pyjwt': ('CVE-2026-101917',),
}
if have('debian-tracker.json'):
    d = json.load(open(os.path.join(raw, 'debian-tracker.json')))
    o = {}
    for pkg, ids in tracker_keep.items():
        o[pkg] = {}
        for i in ids:
            rs = d[pkg][i]['releases']
            o[pkg][i] = {'releases': {r: {k: v for k, v in x.items() if k in ('status', 'fixed_version')}
                                      for r, x in rs.items()}}
    dump('debian/tracker.json', o)
if have('osv-DEBIAN-CVE-2025-21632.json'):
    dump('osv/vulns/DEBIAN-CVE-2025-21632.json', osv(json.load(open(os.path.join(raw, 'osv-DEBIAN-CVE-2025-21632.json')))))
