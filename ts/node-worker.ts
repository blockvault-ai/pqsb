/**
 * worker_threads entry of the pqsb service, spawned by node.ts. CPU only:
 * a GPU cannot be sent to a worker thread (see inline.ts for Dawn).
 */
import { parentPort } from 'node:worker_threads';

import type { PqsbRequest, PqsbResponse } from './messages.ts';
import { loadPqsbModule } from './node-wasm.ts';
import { createService } from './service.ts';

if (parentPort === null) {
  throw new Error('node-worker.ts must run in a worker thread');
}

const port = parentPort;
const service = createService({ loadModule: loadPqsbModule });

function post(response: PqsbResponse): void {
  port.postMessage(response);
}

function onMessage(request: PqsbRequest): void {
  void service.handle(request, post);
}

port.on('message', onMessage);
