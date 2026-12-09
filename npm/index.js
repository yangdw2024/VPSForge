"use strict";

const { spawnSync } = require("child_process");

const PKG_VERSION = require("./package.json").version;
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

  if (process.env.VPS_FORGE_NO_AUTO_INSTALL === "1") {
    process.stderr.write(`[vps-forge] Auto-install disabled via VPS_FORGE_NO_AUTO_INSTALL=1.\n`);
    return false;
  }
  const pinned = `${PYPI_PACKAGE}==${PKG_VERSION}`;
  process.stderr.write(`[vps-forge] Python package '${pinned}' not found; installing via pip...\n`);
  const install = spawnSync(
    python.cmd,
    [...python.prefix, "-m", "pip", "install", pinned],
    { stdio: "inherit" }
  );
  return install.status === 0;
}

function runVpsForge(args = [], options = {}) {
  if (args.length === 1 && (args[0] === "--version" || args[0] === "-V")) {
    process.stdout.write(`vps-forge ${PKG_VERSION}\n`);
    return 0;
  }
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
