# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, provider quotas, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.7.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.7.0/wirepulse-v1.7.0-aarch64-apple-darwin.tar.gz"
      sha256 "6261986859097e0acd40d96ef4f608185956477af4c8d17261d9daf570d3972b"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.7.0/wirepulse-v1.7.0-x86_64-apple-darwin.tar.gz"
      sha256 "d9df74f84e42ff2d5bb939089a883a88b2897f1f318ed8e69c49d82b24571494"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.7.0/wirepulse-v1.7.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "82c171b9f89795d46a5bedf72188097fda84c190e8df640eb29326b65b5eb615"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.7.0/wirepulse-v1.7.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "d569f089ab5987cf139a52bf1b84ebde3f4ba04ae430f590550f151203de653b"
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
    assert_match "wirepulse 1.7.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
