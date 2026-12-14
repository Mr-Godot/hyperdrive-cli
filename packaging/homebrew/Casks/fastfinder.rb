cask "fastfinder" do
  version "0.1.3"
  sha256 "REPLACE_WITH_RELEASE_DMG_SHA256"

  url "https://fastfinder.dev/releases/FastFinder-#{version}-universal.dmg"
  name "FastFinder"
  desc "Instant file search app with bundled Hyperdrive daemon, hyp CLI, and hyperdrive-mcp"
  homepage "https://fastfinder.dev"

  depends_on macos: ">= :sonoma"

  app "FastFinder.app"
  binary "#{appdir}/FastFinder.app/Contents/MacOS/hyp"
  binary "#{appdir}/FastFinder.app/Contents/MacOS/hyp", target: "hd"
  binary "#{appdir}/FastFinder.app/Contents/MacOS/hyp", target: "hgrep"
  binary "#{appdir}/FastFinder.app/Contents/MacOS/hyp", target: "hfind"
  binary "#{appdir}/FastFinder.app/Contents/MacOS/hyperdrive-mcp"

  caveats <<~EOS
    FastFinder bundles hyperdrive-helper, hyperdrive-mcp, and the hyp/hd/hgrep/hfind CLIs.
    To register Hyperdrive across installed AI coding agents (Claude Code, Antigravity, Grok, Cursor, etc.):
      hyp --setup --agents
    To verify index status:
      hyp --doctor
    To cleanly revert agent registrations:
      hyp --revert
  EOS

  zap trash: [
    "~/Library/Application Support/ca.talk2me.fastfinder",
    "~/Library/Caches/ca.talk2me.fastfinder",
    "~/Library/Preferences/ca.talk2me.fastfinder.plist",
  ]
end
