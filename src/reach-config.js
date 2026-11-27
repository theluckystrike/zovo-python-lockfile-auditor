'use strict';
module.exports = {
  prefix: 'zovoPylock',
  triesKey: 'zovoPylock.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditPylock', title: 'Audit Python lockfile security', command: 'zovoPylock.auditPylock' },
    { id: 'diffPylock', title: 'Compare two Python lockfiles', command: 'zovoPylock.diffPylock' },
    { id: 'exportPylockInventory', title: 'Export Python dependency inventory', command: 'zovoPylock.exportPylockInventory' },
  ],
};
