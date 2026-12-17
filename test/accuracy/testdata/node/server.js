const express = require('express'); const _ = require('lodash');
const app = express(); app.get('/', (q, r) => r.send(_.join(['ok'], '')));
app.listen(18081);
