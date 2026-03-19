#!/usr/bin/env python3
"""
github_push.py — Initialize git repo and push to GitHub.

USAGE:
  1. Install Git from https://git-scm.com/download/win
  2. Create an empty repo on GitHub (no README, no .gitignore)
  3. Run: python github_push.py
"""

import subprocess
import sys
import os

# ─── CONFIGURE THIS ───────────────────────────────────────────────────────────
GITHUB_USERNAME = "YOUR_GITHUB_USERNAME"          # ← Change this
REPO_NAME       = "phishing-detection-system"     # ← Your GitHub repo name
YOUR_NAME       = "Your Name"                     # ← Your full name
YOUR_EMAIL      = "your@email.com"                # ← Your GitHub email
# ──────────────────────────────────────────────────────────────────────────────


def run(cmd, check=True):
    print(f"  > {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.stdout: print(result.stdout.strip())
    if result.stderr: print(result.stderr.strip())
    if check and result.returncode != 0:
        print(f"\n❌ Command failed: {cmd}")
        sys.exit(1)
    return result


def main():
    print("""
╔══════════════════════════════════════════════════╗
║   🛡️  PhishGuard AI — GitHub Push Script        ║
╚══════════════════════════════════════════════════╝
""")

    # Validate config
    if "YOUR_" in GITHUB_USERNAME or "YOUR_" in YOUR_EMAIL:
        print("❌ Please update GITHUB_USERNAME, YOUR_NAME, and YOUR_EMAIL at the top of this script first!")
        sys.exit(1)

    remote_url = f"https://github.com/{GITHUB_USERNAME}/{REPO_NAME}.git"
    print(f"📦 Repository: {remote_url}\n")

    # Configure git identity
    print("⚙️  Configuring git identity...")
    run(f'git config user.name "{YOUR_NAME}"')
    run(f'git config user.email "{YOUR_EMAIL}"')

    # Initialize repo
    print("\n🔧 Initializing git repository...")
    run("git init")

    # Add all files
    print("\n📁 Staging all files...")
    run("git add .")

    # Show what will be committed
    print("\n📋 Files to be committed:")
    run("git status --short", check=False)

    # Commit
    print("\n✅ Creating first commit...")
    run('git commit -m "feat: initial commit — PhishGuard AI v1.0.0"')

    # Rename branch to main
    run("git branch -M main")

    # Add remote
    print(f"\n🔗 Adding remote: {remote_url}")
    run(f"git remote add origin {remote_url}", check=False)  # may already exist

    # Push
    print("\n🚀 Pushing to GitHub...")
    print("   (You may be asked for your GitHub username and token/password)")
    run("git push -u origin main")

    print(f"""
╔══════════════════════════════════════════════════╗
║   ✅ Successfully pushed to GitHub!              ║
╠══════════════════════════════════════════════════╣
║  View: https://github.com/{GITHUB_USERNAME}/{REPO_NAME}
╚══════════════════════════════════════════════════╝
""")


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    main()
