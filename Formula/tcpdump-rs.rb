class TcpdumpRs < Formula
  desc "Port of tcpdump to Rust with the same output"
  homepage "https://github.com/BrineStorm/tcpdump-rs"
  version "0.2.1"
  license "BSD-3-Clause"

  on_macos do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.1/tcpdump-rs-0.2.1-aarch64-macos.tar.gz"
      sha256 "4ee364146f589644e74f63a1f9d643e4d0fa389fc22d6e1e61a97a77ccaacd7e"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.1/tcpdump-rs-0.2.1-x86_64-macos.tar.gz"
      sha256 "9a02e09b9a7f3fd6eb62aeed8a020cc7d727dd7124ed5bad5a90b6d743c3ce62"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.1/tcpdump-rs-0.2.1-aarch64-linux.tar.gz"
      sha256 "2f3f36e8e4d633d804558ce29a2a1f9cc7d1b039bbeda5a54406a96859b519aa"
    end
    on_intel do
      url "https://github.com/BrineStorm/tcpdump-rs/releases/download/v0.2.1/tcpdump-rs-0.2.1-x86_64-linux.tar.gz"
      sha256 "f497a3c11d1dfa4a74ee52e474c121542c75ecae4488b657adb74edc129d20b0"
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
