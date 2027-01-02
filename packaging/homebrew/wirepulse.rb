# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, provider quotas, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.9.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.9.0/wirepulse-v1.9.0-aarch64-apple-darwin.tar.gz"
      sha256 "ca665ac597bdd72d5d04c29b7cec7e4b067b1eb41c872a330b16f49620c2c083"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.9.0/wirepulse-v1.9.0-x86_64-apple-darwin.tar.gz"
      sha256 "193bbc6448efbdc20d9f5d777dc06f070e21cfc7a664de49576d92f1ebfc32b8"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.9.0/wirepulse-v1.9.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "04bea1222e33493cf90ff46c4d943aa51289a52905c5740a49d3d233497f38f6"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.9.0/wirepulse-v1.9.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3b4e4506e5311acfc7e90bb9396333ad6d6c26fa5e51f1abfe12d4f98206d7d1"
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
    assert_match "wirepulse 1.9.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
