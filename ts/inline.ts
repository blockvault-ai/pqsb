/**
 * An in-thread transport: the service runs in the caller's thread, with its
 * own WASM instance, and messages are cloned as a Worker would clone them.
 * Use it where there are no workers, or to give the service a GPU that
 * cannot be sent to a worker (Dawn under Node):
 *
 *   createPqsbClient(() => inlinePort({ loadModule: loadPqsbModule, gpu }))
 *
 * The search blocks the thread between progress reports.
 */
import type { PqsbPort } from './client.ts';
import type { ServiceDeps } from './service.ts';
import { createService } from './service.ts';

export function inlinePort(deps: ServiceDeps): PqsbPort {
  const service = createService(deps);
  let open = true;
  const port: PqsbPort = {
    onmessage: null,
    postMessage(message) {
      const received = structuredClone(message);
      queueMicrotask(() => {
        void service.handle(received, (response) => {
          if (open) {
            port.onmessage?.({ data: structuredClone(response) });
          }
        });
      });
    },
    terminate() {
      open = false;
      void service.dispose();
    },
  };
  return port;
}
