class TcpdumpRs < Formula
  desc "Port of tcpdump to Rust with the same output"
  homepage "https://github.com/BrineStorm/tcpdump-rs"
  version "0.1.2"
  license "BSD-3-Clause"

  on_macos do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.2/tcpdump-rs-0.1.2-aarch64-macos.tar.gz"
      sha256 "4cf198fa838c0ae633bf5ca172e9b97ccd3351e1fe64993e7fc0a022ff4fffde"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.2/tcpdump-rs-0.1.2-x86_64-macos.tar.gz"
      sha256 "3abcb7156208ea2d27906959e0fce6e955ce50c2c2582ab8b85bae27f921f177"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.2/tcpdump-rs-0.1.2-aarch64-linux.tar.gz"
      sha256 "add7401ab4d1c5dbb4eb3a95a3c6a07c753345d89e9a7215afc5a56ca919851d"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.2/tcpdump-rs-0.1.2-x86_64-linux.tar.gz"
      sha256 "a5c669e3b26a660243a6e2229161612c6551fc8442b3025cbb50377be4d5c673"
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
