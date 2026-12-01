"use strict";

const { spawnSync } = require("child_process");

const PYPI_PACKAGE = "vps-forge";
const PYTHON_MODULE = "vps_forge";

function findPython() {
  const candidates =
    process.platform === "win32"
      ? [
          { cmd: "python", prefix: [] },
          { cmd: "py", prefix: ["-3"] },
          { cmd: "python3", prefix: [] },
        ]
      : [
          { cmd: "python3", prefix: [] },
          { cmd: "python", prefix: [] },
        ];

  for (const candidate of candidates) {
    const check = spawnSync(
      candidate.cmd,
      [...candidate.prefix, "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"],
      { stdio: "ignore" }
    );
    if (check.status === 0) {
      return candidate;
    }
  }
  return null;
}

function ensureInstalled(python) {
  const probe = spawnSync(
    python.cmd,
    [...python.prefix, "-c", `import ${PYTHON_MODULE}`],
    { stdio: "ignore" }
  );
  if (probe.status === 0) {
    return true;
  }

  process.stderr.write(
    `[vps-forge] Python package '${PYPI_PACKAGE}' not found; installing via pip...\n`
  );
  const install = spawnSync(
    python.cmd,
    [...python.prefix, "-m", "pip", "install", PYPI_PACKAGE],
    { stdio: "inherit" }
  );
  return install.status === 0;
}

function runVpsForge(args = [], options = {}) {
  const python = findPython();
  if (!python) {
    process.stderr.write(
      "[vps-forge] Error: Python >= 3.10 is required. Please install Python 3.10+ and retry.\n"
    );
    return 1;
  }

  if (!ensureInstalled(python)) {
    process.stderr.write(
      `[vps-forge] Error: Failed to install '${PYPI_PACKAGE}' via pip.\n`
    );
    return 1;
  }

  const result = spawnSync(
    python.cmd,
    [...python.prefix, "-m", PYTHON_MODULE, ...args],
    {
      stdio: options.stdio || "inherit",
      cwd: options.cwd || process.cwd(),
      env: options.env || process.env,
    }
  );

  if (result.error) {
    process.stderr.write(`[vps-forge] Execution error: ${result.error.message}\n`);
    return 1;
  }
  return typeof result.status === "number" ? result.status : 1;
}

module.exports = {
  findPython,
  ensureInstalled,
  runVpsForge,
};
