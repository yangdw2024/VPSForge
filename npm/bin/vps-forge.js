#!/usr/bin/env node
"use strict";

const { runVpsForge } = require("../index.js");

const exitCode = runVpsForge(process.argv.slice(2));
process.exit(exitCode);
