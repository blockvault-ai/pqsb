/* The same worker with WebGPU hidden: every spend runs on the CPU (WASM). */
Object.defineProperty(self.navigator, 'gpu', { value: undefined });
await import('@blockvault-ai/pqsb/worker');
