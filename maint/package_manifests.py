"""Writes the Homebrew formula and the Scoop and winget manifests of a release.

Usage, from the root of the project, after the release workflow attached the
archives to the release of the version in Cargo.toml:
    gh release download v<version> --pattern SHA256SUMS --dir target
    python -I maint/package_manifests.py target/SHA256SUMS

Writes Formula/tcpdump-rs.rb, for `brew tap` with the URL of this repository,
and bucket/tcpdump-rs.json, for `scoop bucket add` with the same URL. Both
point at the archives of the release and check them by their SHA-256.

Writes the winget manifests to winget/<version>, ready to be copied to
manifests/b/BrineStorm/tcpdump-rs/<version> of microsoft/winget-pkgs.
"""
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


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    ver, digests = version(), sums(sys.argv[1])
    files = [('Formula/tcpdump-rs.rb', formula(ver, digests)),
             ('bucket/tcpdump-rs.json', scoop(ver, digests))]
    files += [(f'winget/{ver}/{name}', text)
              for name, text in winget(ver, digests).items()]
    for path, text in files:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(text)
        print(path)


main()
