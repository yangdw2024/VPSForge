# @yangdw2024/vps-forge

Node.js CLI wrapper for **[vps-forge](https://github.com/yangdw2024/VPSForge)** — an idempotent, rollback-safe VPS provisioning framework (Ansible + Python CLI).

## Usage

```bash
# Run directly with npx (auto-installs Python package `vps-forge` if missing)
npx @yangdw2024/vps-forge --help
npx @yangdw2024/vps-forge init
npx @yangdw2024/vps-forge doctor

# Or install globally
npm install -g @yangdw2024/vps-forge
vps-forge --help
```

> **Note**: Requires Python 3.10+. On Windows, `vps-forge apply` safely intercepts execution and outputs the exact WSL2 command to run Ansible.

## Links

- GitHub: https://github.com/yangdw2024/VPSForge
- PyPI: https://pypi.org/project/vps-forge/
