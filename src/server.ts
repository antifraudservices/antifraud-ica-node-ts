import {createIcaBetaDemoServer, createIcaLocalTestServer} from './beta-demo-server.js'
import {createIcaLocalNetworkAdmissionServer, createIcaTestNetworkAdmissionServer} from './test-network-admission-runtime.js'

const port = Number.parseInt(process.env.PORT ?? '8080', 10)
const stage = process.env.ANTIFRAUD_DEPLOYMENT_STAGE
if (process.env.ANTIFRAUD_ICA_TEST_NETWORK_MODE !== undefined && stage !== 'test-network') {
  throw new Error('ICA Test Network mode requires the test-network deployment.')
}
const localTest = stage === 'test'
const localNetwork = stage === 'local-network'
function selectServer() {
  switch (stage) {
    case 'test': return createIcaLocalTestServer(process.env)
    case 'local-network': return createIcaLocalNetworkAdmissionServer(process.env)
    case 'test-network': return createIcaTestNetworkAdmissionServer(process.env)
    default: return createIcaBetaDemoServer(process.env)
  }
}
const server = selectServer()
server.listen(port, localTest || localNetwork ? '127.0.0.1' : '0.0.0.0', () => process.stdout.write(`Antifraud ICA listening on ${port}\n`))
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => server.close(() => process.exit(0)))
