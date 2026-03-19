# Contributing to PhishGuard AI

Thank you for your interest in contributing! 🛡️

## Getting Started

1. **Fork** the repository
2. **Clone** your fork:
   ```bash
   git clone https://github.com/YOUR_USERNAME/phishing-detection-system.git
   cd phishing-detection-system
   ```
3. **Create a virtual environment** and install dependencies:
   ```bash
   python -m venv venv
   venv\Scripts\activate        # Windows
   source venv/bin/activate     # Linux/Mac
   pip install -r requirements.txt
   ```

## Ways to Contribute

- 🐛 **Bug reports** — Open an issue with steps to reproduce
- 💡 **Feature requests** — Open an issue describing your idea
- 📊 **Better datasets** — Link to public phishing datasets
- 🌐 **Language support** — Add more Indian language detectors
- 🧪 **Tests** — Add unit tests for any module
- 📖 **Documentation** — Improve README or add docstrings

## Development Workflow

1. Create a branch: `git checkout -b feature/your-feature-name`
2. Make your changes
3. Run a quick smoke test: `python demo/demo_run.py`
4. Commit: `git commit -m "feat: your commit message"`
5. Push: `git push origin feature/your-feature-name`
6. Open a **Pull Request**

## Commit Message Format

Use conventional commits:

| Prefix | Purpose |
|--------|---------|
| `feat:` | New feature |
| `fix:` | Bug fix |
| `docs:` | Documentation update |
| `refactor:` | Code refactor |
| `test:` | Adding tests |
| `chore:` | Build/tooling updates |

## Project Structure

```
phishing-detection-system/
├── app/services/     ← Detection services (edit here for ML logic)
├── ml/               ← Training scripts (add datasets here)
├── frontend/         ← Streamlit dashboard
├── website/          ← Static website
├── demo/             ← CLI demo scripts
└── data/             ← Sample data
```

## Code Style

- Follow **PEP 8**
- Use **type hints** on all function signatures
- Add **docstrings** to all public functions
- Keep services stateless where possible

## Questions?

Open an issue or start a GitHub Discussion.
