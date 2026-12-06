import { readFileSync } from 'node:fs'
import { runSimulation } from '@actsecurity/iam-simulate'

const probes = JSON.parse(readFileSync(0, 'utf8'))
const decisions = {
  Allowed: 'allowed',
  ExplicitlyDenied: 'explicitDeny',
  ImplicitlyDenied: 'implicitDeny'
}
const results = []
for (const { Name, Base, Grant, Action, Resource, Context } of probes) {
  const accountId = '123456789012'
  const result = await runSimulation({
    request: {
      principal: `arn:aws:iam::${accountId}:user/synthetic-simulator-identity`,
      action: Action,
      resource: { accountId, resource: Resource },
      contextVariables: Context
    },
    identityPolicies: [{ name: 'template', policy: JSON.parse(Base) }],
    permissionBoundaryPolicies: [{ name: 'grant', policy: JSON.parse(Grant) }],
    serviceControlPolicies: [],
    resourceControlPolicies: []
  }, {})
  if (result.resultType !== 'single' || !decisions[result.overallResult]) {
    throw new Error(`${Name}: unexpected simulation response ${JSON.stringify(result)}`)
  }
  results.push(decisions[result.overallResult])
}
console.log(JSON.stringify(results))
