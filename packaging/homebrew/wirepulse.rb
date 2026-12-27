# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.5.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.5.0/wirepulse-v1.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "2bddeebe5077c947dc8454fc5255ab9f917dc322f7937c6d96e526ecc333bf76"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.5.0/wirepulse-v1.5.0-x86_64-apple-darwin.tar.gz"
      sha256 "3ee9e0be582ea815f98c1c04e5d4957c2303e5314d8d5e326e223b50b7874dd0"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.5.0/wirepulse-v1.5.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "f84fba29148b56884501d86d7540020d8904c18d421ae09aa14738cfe7af2e85"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.5.0/wirepulse-v1.5.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "b7574b0aad9841cda5ee40cdc853a27996ca43660d23269e044a05f478e6aa0f"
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
    assert_match "wirepulse 1.5.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
