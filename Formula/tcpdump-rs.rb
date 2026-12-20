class TcpdumpRs < Formula
  desc "Port of tcpdump to Rust with the same output"
  homepage "https://github.com/BrineStorm/tcpdump-rs"
  version "0.1.1"
  license "BSD-3-Clause"

  on_macos do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.1/tcpdump-rs-0.1.1-aarch64-macos.tar.gz"
      sha256 "cfa4b422619c2bfbcc4cafd27f7e15c31e937c760fef24e081988932b31336eb"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.1/tcpdump-rs-0.1.1-x86_64-macos.tar.gz"
      sha256 "16f50be51f6b1b3d780c5681e844545b47847ec140b89fe6b16e58f767d79bc0"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.1/tcpdump-rs-0.1.1-aarch64-linux.tar.gz"
      sha256 "d25489f948879d200907a9f8bf22db7743d5c61c4583167bea819d17b67177de"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.1.1/tcpdump-rs-0.1.1-x86_64-linux.tar.gz"
      sha256 "74c8e0489a597b8ce26c37fc574bcbb08cd3e449881f161c55442721686cb57c"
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
