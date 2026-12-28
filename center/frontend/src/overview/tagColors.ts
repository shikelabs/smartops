export function severityColor(value?: string) {
  if (value === 'critical' || value === 'high') return 'red';
  if (value === 'medium') return 'orange';
  return 'blue';
}

export function statusColor(value?: string) {
  if (value === 'success' || value === 'active' || value === 'approved' || value === 'healthy') return 'green';
  if (value === 'pending' || value === 'warning' || value === 'queued' || value === 'running' || value === 'partial_failure') return 'gold';
  if (value === 'uncertain' || value === 'failed' || value === 'rejected' || value === 'cancelled') return 'red';
  return 'default';
}
