# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, provider quotas, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.8.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.8.0/wirepulse-v1.8.0-aarch64-apple-darwin.tar.gz"
      sha256 "84eaef1145e67237ddf2f657d6995063b24aeff8b28a2cddfe305678bdef1035"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.8.0/wirepulse-v1.8.0-x86_64-apple-darwin.tar.gz"
      sha256 "bfd46f88ba35b783f2b8254e64e3a432bdd377a540561bf7a0d44c6b8854bdce"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.8.0/wirepulse-v1.8.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "793e5c264bcf76a370a269cdb25feb0f2fda3e06ac24b64e48e6a4245eead1ae"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.8.0/wirepulse-v1.8.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "c945bcea40bd1afa91e80c6df90eef8e4e15bf08a881cb8c9760216b7d54a5c6"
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
    assert_match "wirepulse 1.8.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
