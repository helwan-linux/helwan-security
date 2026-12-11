# Maintainer: Saeed Badrelden

pkgname=hel-sec-audit
pkgver=1.0.0
pkgrel=1
pkgdesc="Real, read-only security audit for Linux: updates & CVEs, ports, firewall, SSH, accounts, kernel hardening, threat indicators"
arch=('any')
url="https://github.com/helwan-linux/helwan-security"
license=('MIT')
depends=('python' 'python-pyqt5' 'python-psutil')
optdepends=('polkit: "Run as administrator" button (full-depth audit)'
            'pacman-contrib: fresh update check (checkupdates) without root'
            'clamav: malware scanner status checks'
            'debsums: package integrity on Debian-based systems')
source=("${pkgname}-${pkgver}.tar.gz::https://codeload.github.com/helwan-linux/helwan-security/tar.gz/refs/heads/main")
md5sums=('SKIP')

package() {
  install -d "${pkgdir}/opt/${pkgname}"
  cp -r "${srcdir}/helwan-security-main/hel-sec-audit/"* "${pkgdir}/opt/${pkgname}/"
  chmod +x "${pkgdir}/opt/${pkgname}/main.py"

  install -d "${pkgdir}/usr/bin"
  ln -s "/opt/${pkgname}/main.py" "${pkgdir}/usr/bin/${pkgname}"

  install -Dm644 "${srcdir}/helwan-security-main/hel-sec-audit/hel-sec-audit.desktop" \
    "${pkgdir}/usr/share/applications/${pkgname}.desktop"
  install -Dm644 "${srcdir}/helwan-security-main/hel-sec-audit/gui/assets/app_icon.png" \
    "${pkgdir}/usr/share/pixmaps/${pkgname}.png"
  install -Dm644 "${srcdir}/helwan-security-main/hel-sec-audit/LICENSE" \
    "${pkgdir}/usr/share/licenses/${pkgname}/LICENSE"
}
