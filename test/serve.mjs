// Serves the built Worker from Node, under the same kind of path the Spore preview uses.
import { createServer } from 'node:http';
const worker = (await import('../dist/worker.js')).default;
export const PATH = '/api/sessions/test/live/';
export const serve = (port = 0) => new Promise((ok) => {
  const s = createServer(async (q, r) => {
    const res = await worker.fetch(new Request('http://localhost' + q.url, { method: q.method }));
    r.writeHead(res.status, Object.fromEntries(res.headers)); r.end(Buffer.from(await res.arrayBuffer()));
  }).listen(port, '127.0.0.1', () => ok({ base: `http://127.0.0.1:${s.address().port}${PATH}`, close: () => s.close() }));
});
if (process.argv[2]) console.log((await serve(Number(process.argv[2]))).base);
