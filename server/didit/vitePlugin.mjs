// Mounts the Didit routes on the Vite dev and preview servers, so `npm start` serves them.
import { loadConfig } from './config.mjs';
import { createStore } from './store.mjs';
import { createDiditRoutes } from './routes.mjs';

export function diditApi(env = process.env) {
  let middleware;
  const getMiddleware = () => {
    if (!middleware) middleware = createDiditRoutes({ config: loadConfig(env), store: createStore() });
    return middleware;
  };
  return {
    name: 'didit-api',
    configureServer(server) {
      server.middlewares.use((req, res, next) => getMiddleware()(req, res, next));
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, res, next) => getMiddleware()(req, res, next));
    },
  };
}
