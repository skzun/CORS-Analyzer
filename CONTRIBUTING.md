# Contributing Guide

## Getting Started

### Prerequisites
- Python 3.11+
- Git
- (Optional) Playwright for browser validation

### Setup Development Environment

```bash
# Fork and clone
git clone https://github.com/<your-username>/cors-analyzer.git
cd cors-analyzer

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# Install in development mode
pip install -e .[gui,dev]

# Install Playwright for browser tests
pip install playwright && playwright install

# Run tests to verify setup
python -m pytest tests/ -x -q
```

---

## Project Structure

```
cors-analyzer/
├── app/
│   ├── cli/           # Typer CLI commands
│   ├── gui/           # Tkinter GUI
│   ├── core/          # CORS analysis logic (pure Python)
│   ├── adapters/      # External integrations (HTTP, Browser)
│   ├── services/      # Orchestration services
│   └── domain/        # Entities, Value Objects, Ports
├── tests/
│   ├── unit/          # 376 unit tests
│   └── factories/     # test data factories
├── docs/              # Documentation
├── pyproject.toml     # Project config
└── README.md
```

---

## Development Workflow

### 1. Create Feature Branch
```bash
git checkout -b feature/your-feature-name
```

### 2. Write Tests First (TDD)
- Add tests to appropriate `tests/unit/test_*.py`
- For new finding types: `test_analyzer.py`
- For new origin types: `test_origin_generator.py`
- For CLI: `test_cli_main.py`
- For GUI: `test_gui_app.py`

### 3. Implement Feature
- Follow existing patterns in `app/core/`, `app/cli/`, `app/gui/`
- Keep domain layer pure (no external deps)
- Core layer: business logic only
- Adapters: external integrations

### 4. Run Tests
```bash
# Fast feedback
python -m pytest tests/unit/test_<your_module>.py -x -v

# Full suite
python -m pytest tests/ -x -q
```

### 5. Check Code Quality
```bash
# Type checking (if configured)
# mypy app/

# Linting (if configured)
# ruff app/
```

### 6. Commit & Push
```bash
git add .
git commit -m "feat: add new finding type for XYZ bypass"
git push origin feature/your-feature-name
```

### 7. Create Pull Request
- Clear title and description
- Reference related issues
- Include test output
- Screenshots for GUI changes

---

## Adding New Finding Types

### 1. Update Domain Enum
```python
# app/domain/entities/finding.py
class FindingType(str, Enum):
    # ... existing ...
    YOUR_NEW_TYPE = "YOUR_NEW_TYPE"
    YOUR_NEW_TYPE_CREDENTIALS = "YOUR_NEW_TYPE_CREDENTIALS"
```

### 2. Add Definition to Analyzer
```python
# app/core/analyzer.py
FINDING_DEFINITIONS = {
    # ... existing ...
    "YOUR_NEW_TYPE": {"severity": Severity.HIGH, "cvss": 7.5, "cwe": "CWE-346"},
    "YOUR_NEW_TYPE_CREDENTIALS": {"severity": Severity.CRITICAL, "cvss": 9.8, "cwe": "CWE-346"},
}
```

### 3. Add Classification
```python
# app/core/classification.py
CREDENTIAL_DEPENDENT_TYPES.add("YOUR_NEW_TYPE")
CREDENTIAL_DEPENDENT_TYPES.add("YOUR_NEW_TYPE_CREDENTIALS")
```

### 4. Add Origin Generator (if new attack vector)
```python
# app/core/origin_generator.py
def generate_all(self):
    # ... existing ...
    add({"origin": "your-payload", "type": "YOUR_NEW_TYPE"})
```

### 5. Add TYPE_MAP Entry
```python
# app/core/analyzer.py
TYPE_MAP = {
    # ... existing ...
    "YOUR_NEW_TYPE": "YOUR_NEW_TYPE",
}
```

### 6. Add Tests
```python
# tests/unit/test_analyzer.py
def test_your_new_type():
    # Create response that triggers your finding
    # Assert finding type and severity
```

---

## Adding New Origin Types

### 1. Add to OriginGenerator
```python
# app/core/origin_generator.py
def generate_all(self):
    # ... existing ...
    add({"origin": "your-origin", "type": "YOUR_NEW_ORIGIN_TYPE"})
```

### 2. Ensure TYPE_MAP Has Mapping
```python
# app/core/analyzer.py
TYPE_MAP = {
    "YOUR_NEW_ORIGIN_TYPE": "YOUR_NEW_FINDING_TYPE",
    # or identity mapping:
    "YOUR_NEW_ORIGIN_TYPE": "YOUR_NEW_ORIGIN_TYPE",
}
```

### 3. Add Classification if Needed
```python
# app/core/classification.py
CREDENTIAL_DEPENDENT_TYPES.add("YOUR_NEW_FINDING_TYPE")
```

### 4. Add Tests
```python
# tests/unit/test_origin_generator.py
def test_your_new_origin():
    gen = OriginGenerator("https://example.com")
    origins = gen.generate_all()
    assert any(o["type"] == "YOUR_NEW_ORIGIN_TYPE" for o in origins)
```

---

## Code Style Guidelines

### Python Style
- Follow PEP 8
- Type hints required for public APIs
- Docstrings for public classes/functions
- No comments unless explaining *why*, not *what*

### Architecture Rules
- **Domain**: Zero external dependencies
- **Core**: Depends only on Domain
- **Services**: Orchestration only, no business logic
- **Adapters**: Implement Domain ports
- **CLI/GUI**: Thin presentation layer

### Testing
- Unit tests for all new logic
- Mock external dependencies (HTTP, browser, filesystem)
- Use factories from `tests/factories/`
- Aim for >90% coverage on new code

### Git Commits
```
feat: add new feature
fix: bug fix
refactor: code restructuring
test: add tests
docs: documentation updates
style: formatting
perf: performance improvement
```

---

## Release Process

1. Update version in `app/config/settings.py` and `pyproject.toml`
2. Update CHANGELOG.md
3. Run full test suite
4. Create release tag: `git tag v0.2.0`
5. Push tag: `git push origin v0.2.0`
6. GitHub Actions builds and publishes

---

## Security Considerations

- Only scan authorized endpoints
- Never commit secrets/API keys
- Report vulnerabilities privately via GitHub Security Advisory
- This tool is for defensive security testing only