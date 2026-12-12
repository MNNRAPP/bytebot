const Module = require('module');
const original = Module.prototype.require;

Module.prototype.require = function (id) {
  if (id === 'next') {
    function next() {
      return {
        prepare() {
          return Promise.resolve();
        },
        getRequestHandler() {
          return function handle(_req, res) {
            res.statusCode = 200;
            res.end('next');
          };
        },
        getUpgradeHandler() {
          return function upgrade() {};
        },
      };
    }
    next.default = next;
    return next;
  }
  return original.apply(this, arguments);
};
