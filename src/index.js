'use strict';

/** Public entry point: codec + zone + resolver + server. */
const codec = require('./codec');
const zone = require('./zone');
const resolver = require('./resolver');
const server = require('./server');

module.exports = { ...codec, ...zone, ...resolver, ...server };
