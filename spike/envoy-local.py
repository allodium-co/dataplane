"""SPIKE: turn the chart's gateway bootstrap plus rendered RDS/CDS into a static
Envoy config, to rehearse the tool route locally (podman) before the kind stack."""
import sys, json, re, yaml
d=sys.argv[1]
t=open('deployments/common/allodium-dataplane-compute/templates/gateway-envoy-config.yaml').read()
body=t.split('envoy.yaml: |\n',1)[1]
body=re.sub(r'\{\{-? end \}\}\s*$','',body)
body=body.replace('{{ .Release.Namespace }}','tenant-acme-compute')
lines=[l[4:] if l.startswith('    ') else l for l in body.splitlines()]
cfg=yaml.safe_load('\n'.join(lines))
rds=json.load(open(d+'/rds.json'))['resources'][0]; rds.pop('@type')
cds=json.load(open(d+'/cds.json'))['resources']
for c in cds: c.pop('@type')
del cfg['dynamic_resources']
hcm=cfg['static_resources']['listeners'][0]['filter_chains'][0]['filters'][0]['typed_config']
del hcm['rds']; hcm['route_config']=rds
cfg['static_resources']['clusters']=[c for c in cfg['static_resources']['clusters'] if c['name']!='xds']+cds
json.dump(cfg,open(d+'/envoy-local.json','w'),indent=1)
print('written')
