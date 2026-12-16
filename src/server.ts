import {createIcaBetaDemoServer, createIcaLocalTestServer} from './beta-demo-server.js'
import {createIcaTestNetworkAdmissionServer} from './test-network-admission-runtime.js'

const port = Number.parseInt(process.env.PORT ?? '8080', 10)
const stage = process.env.ANTIFRAUD_DEPLOYMENT_STAGE
if (process.env.ANTIFRAUD_ICA_TEST_NETWORK_MODE !== undefined && stage !== 'test-network') {
  throw new Error('ICA Test Network mode requires the test-network deployment.')
}
const localTest = stage === 'test'
const server = localTest ? createIcaLocalTestServer(process.env)
  : stage === 'test-network'
    ? createIcaTestNetworkAdmissionServer(process.env)
    : createIcaBetaDemoServer(process.env)
server.listen(port, localTest ? '127.0.0.1' : '0.0.0.0', () => process.stdout.write(`Antifraud ICA listening on ${port}\n`))
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => server.close(() => process.exit(0)))
