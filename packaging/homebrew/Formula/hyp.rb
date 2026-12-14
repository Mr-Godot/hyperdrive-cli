class Hyp < Formula
  desc "Instant file and content search CLI (hyp, hgrep, hfind, hd) for AI agents and developers"
  homepage "https://runhyperdrive.com"
  url "https://github.com/Mr-Godot/hyperdrive-cli/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"
  head "https://github.com/Mr-Godot/hyperdrive-cli.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: ".")
    bin.install_symlink "hyp" => "hgrep"
    bin.install_symlink "hyp" => "hfind"
    bin.install_symlink "hyp" => "hd" unless (bin/"hd").exist?
  end

  def caveats
    <<~EOS
      Hyperdrive CLI installed: hyp, hd, hgrep, and hfind.
      To register Hyperdrive with your AI coding agents (27 supported harnesses):
        hyp --setup --agents
      To verify live daemon connectivity and socket health:
        hyp --doctor
      To cleanly reverse all agent config edits at any time:
        hyp --revert
      For the full macOS background index daemon (hyperdrive-helper) and GUI:
        brew install --cask fastfinder
    EOS
  end

  test do
    assert_match "hyp", shell_output("#{bin}/hyp --version")
    (testpath/"sample.rs").write("pub fn verify_token() -> bool { true }\n")
    out = shell_output("HYPERDRIVE_TIER0=1 #{bin}/hgrep --classic verify_token #{testpath}")
    assert_match "verify_token", out
    found = shell_output("HYPERDRIVE_TIER0=1 #{bin}/hfind sample.rs #{testpath}")
    assert_match "sample.rs", found
  end
end
