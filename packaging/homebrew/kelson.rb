class Kelson < Formula
  desc "Versioned workspaces and on-demand microVM compute for AI agents"
  homepage "https://kelsonfs.dev"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  # Release automation populates the version and SHA256 digests below from each
  # tagged release's SHA256SUMS.txt before publishing this formula to a tap.
  # Do not edit the placeholders manually for unreleased versions; run:
  #   gh release download "v<version>" -p SHA256SUMS.txt
  # and substitute the matching archive checksums when cutting a tap update.
  on_macos do
    on_arm do
      url "https://github.com/kelsonfs/kelson/releases/download/v#{version}/kelson-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/kelsonfs/kelson/releases/download/v#{version}/kelson-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_X64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/kelsonfs/kelson/releases/download/v#{version}/kelson-#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/kelsonfs/kelson/releases/download/v#{version}/kelson-#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X64_SHA256"
    end
  end

  def install
    bin.install "kelson"
    bin.install "kelson-ublkd" if File.exist?("kelson-ublkd")
    bin.install "kelson-guest-agent" if File.exist?("kelson-guest-agent")
  end

  test do
    assert_match "kelson", shell_output("#{bin}/kelson --version")
    system "#{bin}/kelson", "openapi", "--output", testpath/"openapi.json"
    assert_path_exists testpath/"openapi.json"
  end
end
