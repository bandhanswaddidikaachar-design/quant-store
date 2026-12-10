#!/usr/bin/env node
/**
 * CLI entrypoint for QuantStore `store-registry` HTTP service.
 */

import { createStoreRegistryServer } from './server.mjs';

const port = Number(process.env.PORT ?? 4330);
const host = process.env.HOST ?? '127.0.0.1';
const dbPath = process.env.STORE_DB_PATH ?? './.data/quant-store.sqlite';

const app = createStoreRegistryServer({ dbPath });

app.server.listen(port, host, () => {
  console.log(
    JSON.stringify({
      event: 'store_registry.started',
      url: `http://${host}:${port}`,
      dbPath,
      journalMode: app.store.getJournalMode(),
    }),
  );
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, async () => {
    await app.close();
    process.exit(0);
  });
}
