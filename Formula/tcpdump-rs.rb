class TcpdumpRs < Formula
  desc "Port of tcpdump to Rust with the same output"
  homepage "https://github.com/BrineStorm/tcpdump-rs"
  version "0.2.0"
  license "BSD-3-Clause"

  on_macos do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.0/tcpdump-rs-0.2.0-aarch64-macos.tar.gz"
      sha256 "f8927215b4bfe1d047695ca498eb3fbca8735ce94aae334ca57ca00fb4acfc16"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.0/tcpdump-rs-0.2.0-x86_64-macos.tar.gz"
      sha256 "b6324499817b762c46ece1a44bb5c9c21fb6ba20c35647ad74b8bfc1fd44361c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.0/tcpdump-rs-0.2.0-aarch64-linux.tar.gz"
      sha256 "ad35078140ba103e99603612ee51333cb45c651e3af1a57a0ca10e8a7ddc0e24"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.0/tcpdump-rs-0.2.0-x86_64-linux.tar.gz"
      sha256 "a37487519cb818faabf6afc60b5896c64ea42ab05586a3834e37b079be62090e"
    end
  end

  conflicts_with "tcpdump", because: "both install a `tcpdump` program"

  def install
    bin.install "tcpdump"
  end

  test do
    assert_match "tcpdump version", shell_output("#{bin}/tcpdump --version")
  end
end
