# Homebrew formula for tempextAI/homebrew-tap (Formula/wirepulse.rb).
# Refresh SHA-256 values from the published SHA256SUMS.txt on every tagged release.
class Wirepulse < Formula
  desc "Terminal internet speed, AI endpoint quality, model verification, provider quotas, and MCP tool"
  homepage "https://github.com/tempextAI/wirepulse"
  license "Apache-2.0"
  version "1.6.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.6.0/wirepulse-v1.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "a443512636e457e3fc9a1a98858a00da4b6e0282f09c8e7be88bf76ecdd90621"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.6.0/wirepulse-v1.6.0-x86_64-apple-darwin.tar.gz"
      sha256 "0d46fa04e370ae42d61295dcb9e8454ce7e1594ff8acd44b6f66b95db4aaf98d"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.6.0/wirepulse-v1.6.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "3990c53433a9a2fc41f3550492c9003fb379043ad5c38ecb00c8837281ae867e"
    else
      url "https://github.com/tempextAI/wirepulse/releases/download/v1.6.0/wirepulse-v1.6.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "b561e83fed636969556f5e5fd205781e105345e24b53187ee5c0e3b92fe630d6"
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
    assert_match "wirepulse 1.6.0", shell_output("#{bin}/wirepulse --version")
    doctor = shell_output("#{bin}/wirepulse --doctor --offline")
    assert_match '"ok":true', doctor
    assert_match '"network":"skipped"', doctor
  end
end
