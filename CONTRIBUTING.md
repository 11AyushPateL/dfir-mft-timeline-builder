# Contributing

1. Fork the repository and branch from `main`.
2. Install the development dependencies:

   ```bash
   pip install -r requirements-dev.txt
   ```

3. Run the same checks CI runs before opening a pull request:

   ```bash
   python -m ruff check .
   python -m pytest
   ```

4. Keep a pull request focused on one behaviour change and explain the change, not only the
   files touched.
5. New behaviour needs a test that fails without your change.

Do not include real credentials, client data, or personal information in issues, fixtures, or
commit messages.
