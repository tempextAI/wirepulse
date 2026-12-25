# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.3.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/wirepulse-v1.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "b90ffb2f6c3a1c6f22f57104ccc4d77ce6d3c857e861b004e0a4db123bdccd08"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/wirepulse-v1.3.0-x86_64-apple-darwin.tar.gz"
      sha256 "ddc912dd95b3a27782fb34abde9d846ce3f13a99fd82fdabac0f58f463626c2f"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/wirepulse-v1.3.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "ef3e342738fb311ee19b59ad500249c17284afdea1e0b3704fc0ebdcaf551398"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.3.0/wirepulse-v1.3.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "eca750e9768693f413eb8f3fe3452da1cdec3be058842328f7ef5be2c80ac11e"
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
    assert_match "wirepulse 1.3.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
