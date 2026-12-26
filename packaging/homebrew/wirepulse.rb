# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.4.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.4.0/wirepulse-v1.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "fe4e192dfecc18c3e69910d67c9899d4f12882d82d1b370f2e373f8dd5522acb"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.4.0/wirepulse-v1.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "4e7ecf6924038101440dc37da51d6a8653bdf4f162de84aea33d30bd235be369"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.4.0/wirepulse-v1.4.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "21a5e1896f41c0ae9719b8d80533984ff280521a8012deed371b2f5c27e9ac08"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.4.0/wirepulse-v1.4.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "e4970af265648627fffa96e2240e3003c3545ea78ac5b0994dc55ea5972b9b2d"
    end
  end

  def install
    bin.install "wirepulse"
    man1.install "man/wirepulse.1" if File.exist?("man/wirepulse.1")
    bash_completion.install "completions/wirepulse.bash" => "wirepulse" if File.exist?("completions/wirepulse.bash")
    zsh_completion.install "completions/_wirepulse" if File.exist?("completions/_wirepulse")
    fish_completion.install "completions/wirepulse.fish" if File.exist?("completions/wirepulse.fish")
  end

  test do
    assert_match "wirepulse 1.4.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
