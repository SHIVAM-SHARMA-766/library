// capecSeverityTone maps a CAPEC "Typical Severity" to a Tag tone.
export function capecSeverityTone(sev: string | null | undefined): 'red' | 'amber' | 'cyan' | 'zinc' {
  switch ((sev ?? '').toLowerCase()) {
    case 'very high':
    case 'high':
      return 'red'
    case 'medium':
      return 'amber'
    case 'low':
    case 'very low':
      return 'cyan'
    default:
      return 'zinc'
  }
}
