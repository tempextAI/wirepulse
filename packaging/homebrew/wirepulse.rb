# Homebrew formula for TempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed and connection quality instrument"
  homepage "https://github.com/TempextAI/wirepulse"
  license "Apache-2.0"
  version "1.0.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/TempextAI/wirepulse/releases/download/v1.0.0/wirepulse-v1.0.0-aarch64-apple-darwin.tar.gz"
      sha256 "ae6d45504c8cc0ec60b36796a5fe69fd5ca485bd7a0c8402f422545ad2ab3a68"
    else
      url "https://github.com/TempextAI/wirepulse/releases/download/v1.0.0/wirepulse-v1.0.0-x86_64-apple-darwin.tar.gz"
      sha256 "3c93848a5320f29fab5c6bcb4b7b030c888ddb7536034d8712b38c40a41c6a2d"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/TempextAI/wirepulse/releases/download/v1.0.0/wirepulse-v1.0.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "5be60f3f91bc2bbdca068976e655690647b1dceb140e6ad71b7cc68c54c6caf0"
    else
      url "https://github.com/TempextAI/wirepulse/releases/download/v1.0.0/wirepulse-v1.0.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "81cac65cfaca9a70f06d774e9414e10fc5b7f1125a885d2c997fe9eb5103f48d"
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
    assert_match "wirepulse 1.0.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
