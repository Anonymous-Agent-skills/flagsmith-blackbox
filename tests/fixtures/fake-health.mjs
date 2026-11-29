#!/usr/bin/env node
// TEST DOUBLE for an application health check: unhealthy while the culprit flag is enabled.
import { readFileSync } from 'node:fs';
const st = JSON.parse(readFileSync(process.env.FAKE_FLAGSMITH_STATE, 'utf8'));
process.exit(st.flags[st.culprit].enabled ? 1 : 0);
