"""Writes the package recipes and manifests of a release.

Usage, from the root of the project, after the release workflow attached the
archives to the release of the version in Cargo.toml:
    gh release download v<version> --pattern SHA256SUMS --dir target
    curl -L -o target/source.tar.gz <repository>/archive/refs/tags/v<version>.tar.gz
    python -I maint/package_manifests.py target/SHA256SUMS target/source.tar.gz

Writes Formula/tcpdump-rs.rb, for `brew tap` with the URL of this repository,
and bucket/tcpdump-rs.json, for `scoop bucket add` with the same URL. Both
point at the archives of the release and check them by their SHA-256.

Writes the winget manifests to winget/<version>, ready to be copied to
manifests/b/BrineStorm/tcpdump-rs/<version> of microsoft/winget-pkgs.

Writes the PKGBUILD and .SRCINFO of the AUR packages tcpdump-rs, built from
the source archive of the tag, and tcpdump-rs-bin, made of the archives of the
release, to aur/<package>. Writes the APKBUILD for testing/tcpdump-rs of the
Alpine aports to alpine/tcpdump-rs. packages.yml builds all three.
"""
import hashlib
import json
import os
import re
import sys

REPO = 'https://github.com/BrineStorm/tcpdump-rs'
HOMEPAGE = REPO
DESCRIPTION = 'Port of tcpdump to Rust with the same output'


def version():
    with open('Cargo.toml', encoding='utf-8') as f:
        return re.search(r'^version = "([^"]+)"', f.read(), re.M).group(1)


def sums(path):
    """The SHA-256 of each archive, by its file name."""
    result = {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            digest, name = line.split()
            result[name.lstrip('*')] = digest
    return result


def formula(ver, digests):
    def asset(name):
        file = f'tcpdump-rs-{ver}-{name}.tar.gz'
        return (f'      url "{REPO}/releases/download/v{ver}/{file}"\n'
                f'      sha256 "{digests[file]}"\n')
    return (
        'class TcpdumpRs < Formula\n'
        f'  desc "{DESCRIPTION}"\n'
        f'  homepage "{HOMEPAGE}"\n'
        f'  version "{ver}"\n'
        '  license "BSD-3-Clause"\n'
        '\n'
        '  on_macos do\n'
        '    on_arm do\n' + asset('aarch64-macos') + '    end\n'
        '    on_intel do\n' + asset('x86_64-macos') + '    end\n'
        '  end\n'
        '\n'
        '  on_linux do\n'
        '    on_arm do\n' + asset('aarch64-linux') + '    end\n'
        '    on_intel do\n' + asset('x86_64-linux') + '    end\n'
        '  end\n'
        '\n'
        '  conflicts_with "tcpdump", because: "both install a `tcpdump` program"\n'
        '\n'
        '  def install\n'
        '    bin.install "tcpdump"\n'
        '  end\n'
        '\n'
        '  test do\n'
        '    assert_match "tcpdump version", shell_output("#{bin}/tcpdump --version")\n'
        '  end\n'
        'end\n'
    )


def scoop(ver, digests):
    file = f'tcpdump-rs-{ver}-x86_64-windows.zip'
    manifest = {
        'version': ver,
        'description': DESCRIPTION,
        'homepage': HOMEPAGE,
        'license': 'BSD-3-Clause',
        'architecture': {
            '64bit': {
                'url': f'{REPO}/releases/download/v{ver}/{file}',
                'hash': digests[file],
            },
        },
        'bin': 'tcpdump.exe',
        'checkver': 'github',
        'autoupdate': {
            'architecture': {
                '64bit': {
                    'url': f'{REPO}/releases/download/v$version/tcpdump-rs-$version-x86_64-windows.zip',
                    'hash': {'url': '$baseurl/SHA256SUMS'},
                },
            },
        },
    }
    return json.dumps(manifest, indent=4) + '\n'


WINGET_ID = 'BrineStorm.tcpdump-rs'
WINGET_SCHEMA = '1.28.0'


def winget(ver, digests):
    """The version, installer and locale manifests, by file name."""
    file = f'tcpdump-rs-{ver}-x86_64-windows.zip'
    head = (f'PackageIdentifier: {WINGET_ID}\n'
            f'PackageVersion: {ver}\n')

    def tail(kind):
        return (f'ManifestType: {kind}\n'
                f'ManifestVersion: {WINGET_SCHEMA}\n')
    version = head + 'DefaultLocale: en-US\n' + tail('version')
    installer = (
        head
        + 'InstallerType: zip\n'
        'NestedInstallerType: portable\n'
        'NestedInstallerFiles:\n'
        '- RelativeFilePath: tcpdump.exe\n'
        '  PortableCommandAlias: tcpdump-rs\n'
        'Installers:\n'
        '- Architecture: x64\n'
        f'  InstallerUrl: {REPO}/releases/download/v{ver}/{file}\n'
        f'  InstallerSha256: {digests[file].upper()}\n'
        + tail('installer'))
    locale = (
        head
        + 'PackageLocale: en-US\n'
        'Publisher: BrineStorm\n'
        f'PublisherUrl: https://github.com/BrineStorm\n'
        'PackageName: tcpdump-rs\n'
        f'PackageUrl: {REPO}\n'
        'License: BSD-3-Clause\n'
        f'LicenseUrl: {REPO}/blob/v{ver}/LICENSE\n'
        f'ShortDescription: {DESCRIPTION}\n'
        'Description: A port of the tcpdump packet analyzer to Rust that prints the same output'
        ' byte for byte. Capture from an interface needs Npcap.\n'
        'Moniker: tcpdump-rs\n'
        'Tags:\n- network\n- packet\n- pcap\n- pcapng\n- tcpdump\n'
        f'ReleaseNotesUrl: {REPO}/releases/tag/v{ver}\n'
        + tail('defaultLocale'))
    def schema(kind):
        return ('# yaml-language-server: $schema=https://aka.ms/'
                f'winget-manifest.{kind}.{WINGET_SCHEMA}.schema.json\n\n')
    return {f'{WINGET_ID}.yaml': schema('version') + version,
            f'{WINGET_ID}.installer.yaml': schema('installer') + installer,
            f'{WINGET_ID}.locale.en-US.yaml': schema('defaultLocale') + locale}


MAINTAINER = 'BrineStorm <brinestormdev@gmail.com>'
# The capture loads libpcap at run time for Bluetooth, D-Bus and other devices
# without a capture of the port, so the packages name it.
ARCH_DEPENDS = ['glibc', 'libgcc', 'libpcap']
# The programs of the release link the unwinder statically.
ARCH_BIN_DEPENDS = ['glibc', 'libpcap']
# The program is checked on these, and the release has archives for both.
ARCHES = ['x86_64', 'aarch64']


def bash_list(values):
    return '(' + ' '.join(f"'{v}'" for v in values) + ')'


def srcinfo(name, fields, by_arch):
    """The .SRCINFO that `makepkg --printsrcinfo` writes for a PKGBUILD.

    fields are its attributes in the order of makepkg, by_arch the source and
    sums of each architecture in the order of arch.
    """
    lines = [f'pkgbase = {name}']
    for key, values in fields + by_arch:
        lines += [f'\t{key} = {v}' for v in values]
    return '\n'.join(lines) + f'\n\npkgname = {name}\n'


def aur_source(ver, source_sha256):
    url = f'{REPO}/archive/refs/tags/v{ver}.tar.gz'
    pkgbuild = f'''# Maintainer: {MAINTAINER}
pkgname=tcpdump-rs
pkgver={ver}
pkgrel=1
pkgdesc='{DESCRIPTION}'
arch={bash_list(ARCHES)}
url='{REPO}'
license=('BSD-3-Clause')
depends={bash_list(ARCH_DEPENDS)}
makedepends=('cargo')
provides=('tcpdump')
conflicts=('tcpdump')
source=("$pkgname-$pkgver.tar.gz::$url/archive/refs/tags/v$pkgver.tar.gz")
sha256sums=('{source_sha256}')

# The tests compare the output with the sources of tcpdump and libpcap,
# which the archive of the tag does not include.

prepare() {{
  cd "$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  cargo fetch --locked --target "$(rustc -vV | sed -n 's/host: //p')"
}}

build() {{
  cd "$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  export CARGO_TARGET_DIR=target
  cargo build --frozen --release
}}

package() {{
  cd "$pkgname-$pkgver"
  install -Dm755 target/release/tcpdump -t "$pkgdir/usr/bin/"
  install -Dm644 LICENSE -t "$pkgdir/usr/share/licenses/$pkgname/"
}}
'''
    info = srcinfo('tcpdump-rs', [
        ('pkgdesc', [DESCRIPTION]), ('pkgver', [ver]), ('pkgrel', ['1']),
        ('url', [REPO]), ('arch', ARCHES), ('license', ['BSD-3-Clause']),
        ('makedepends', ['cargo']), ('depends', ARCH_DEPENDS),
        ('provides', ['tcpdump']), ('conflicts', ['tcpdump']),
        ('source', [f'tcpdump-rs-{ver}.tar.gz::{url}']),
        ('sha256sums', [source_sha256])], [])
    return pkgbuild, info


def aur_bin(ver, digests):
    def file(arch):
        return f'tcpdump-rs-{ver}-{arch}-linux.tar.gz'

    def url(arch):
        return f'{REPO}/releases/download/v{ver}/{file(arch)}'
    sources = ''.join(
        f'source_{a}=("{file(a)}::{url(a)}")\n'
        f"sha256sums_{a}=('{digests[file(a)]}')\n" for a in ARCHES)
    pkgbuild = f'''# Maintainer: {MAINTAINER}
pkgname=tcpdump-rs-bin
pkgver={ver}
pkgrel=1
pkgdesc='{DESCRIPTION}'
arch={bash_list(ARCHES)}
url='{REPO}'
license=('BSD-3-Clause')
depends={bash_list(ARCH_BIN_DEPENDS)}
provides=('tcpdump-rs' 'tcpdump')
conflicts=('tcpdump-rs' 'tcpdump')
# The program of the release is stripped and has no debug information.
options=('!debug')
{sources}
package() {{
  cd "tcpdump-rs-$pkgver-$CARCH-linux"
  install -Dm755 tcpdump -t "$pkgdir/usr/bin/"
  install -Dm644 LICENSE -t "$pkgdir/usr/share/licenses/$pkgname/"
}}
'''
    by_arch = []
    for a in ARCHES:
        by_arch += [(f'source_{a}', [f'{file(a)}::{url(a)}']),
                    (f'sha256sums_{a}', [digests[file(a)]])]
    info = srcinfo('tcpdump-rs-bin', [
        ('pkgdesc', [DESCRIPTION]),
        ('pkgver', [ver]), ('pkgrel', ['1']), ('url', [REPO]),
        ('arch', ARCHES), ('license', ['BSD-3-Clause']),
        ('depends', ARCH_BIN_DEPENDS), ('provides', ['tcpdump-rs', 'tcpdump']),
        ('conflicts', ['tcpdump-rs', 'tcpdump']), ('options', ['!debug'])],
        by_arch)
    return pkgbuild, info


def alpine(ver, source_sha512):
    return f'''# Contributor: {MAINTAINER}
# Maintainer: {MAINTAINER}
pkgname=tcpdump-rs
pkgver={ver}
pkgrel=0
pkgdesc="{DESCRIPTION}"
url="{REPO}"
# The program is checked on these.
arch="{' '.join(ARCHES)}"
license="BSD-3-Clause"
# Bluetooth, D-Bus and some other devices are captured through libpcap, which
# is loaded at run time. Both packages install /usr/bin/tcpdump.
depends="libpcap !tcpdump"
makedepends="cargo cargo-auditable"
# The tests compare the output with the sources of tcpdump and libpcap,
# which the archive of the tag does not include.
options="!check"
source="$pkgname-$pkgver.tar.gz::{REPO}/archive/refs/tags/v$pkgver.tar.gz"

prepare() {{
	default_prepare
	cargo fetch --target="$CTARGET" --locked
}}

build() {{
	cargo auditable build --frozen --release
}}

package() {{
	install -Dm755 target/release/tcpdump -t "$pkgdir"/usr/bin/
	install -Dm644 LICENSE -t "$pkgdir"/usr/share/licenses/$pkgname/
}}

sha512sums="
{source_sha512}  tcpdump-rs-{ver}.tar.gz
"
'''


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    ver, digests = version(), sums(sys.argv[1])
    with open(sys.argv[2], 'rb') as f:
        source = f.read()
    files = [('Formula/tcpdump-rs.rb', formula(ver, digests)),
             ('bucket/tcpdump-rs.json', scoop(ver, digests))]
    files += [(f'winget/{ver}/{name}', text)
              for name, text in winget(ver, digests).items()]
    for name, (pkgbuild, info) in [
            ('tcpdump-rs', aur_source(ver, hashlib.sha256(source).hexdigest())),
            ('tcpdump-rs-bin', aur_bin(ver, digests))]:
        files += [(f'aur/{name}/PKGBUILD', pkgbuild),
                  (f'aur/{name}/.SRCINFO', info)]
    files.append(('alpine/tcpdump-rs/APKBUILD',
                  alpine(ver, hashlib.sha512(source).hexdigest())))
    for path, text in files:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        print(path)


main()
