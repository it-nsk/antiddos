export function formatDateTime(value: Date | number | string): string {
  const date = value instanceof Date ? value : new Date(value);
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const parts = Object.fromEntries(new Intl.DateTimeFormat('en-CA', {
    timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
  }).formatToParts(date).filter((part) => part.type !== 'literal').map((part) => [part.type, part.value]));
  const offsetMinutes = (Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day), Number(parts.hour), Number(parts.minute)) - Math.floor(date.getTime() / 60000) * 60000) / 60000;
  const sign = offsetMinutes < 0 ? '−' : '+';
  const absolute = Math.abs(offsetMinutes);
  const offset = `UTC${sign}${Math.floor(absolute / 60)}${absolute % 60 ? ':' + String(absolute % 60).padStart(2, '0') : ''}`;
  return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute} ${offset}`;
}

export function formatDuration(value: string): string {
  if (!value || value === 'permanent') return value === 'permanent' ? 'До ручного снятия' : '';
  const text = value.toLowerCase();
  const units: Record<string, number> = {ns:1e-9, us:1e-6, 'µs':1e-6, ms:1e-3, s:1, m:60, h:3600, d:86400};
  const tokens = text.match(/(\d+(?:\.\d+)?|\.\d+)(ns|us|µs|ms|s|m|h|d)/g);
  if (!tokens || tokens.join('') !== text) return value;
  let seconds = tokens.reduce((sum, token) => {
    const match = token.match(/(\d+(?:\.\d+)?|\.\d+)(ns|us|µs|ms|s|m|h|d)/)!;
    return sum + Number(match[1]) * units[match[2]];
  }, 0);
  seconds = Math.ceil(seconds);
  const result: string[] = [];
  for (const [size, suffix] of [[86400,'d'],[3600,'h'],[60,'m'],[1,'s']] as const) {
    const amount = Math.floor(seconds / size);
    if (amount) result.push(`${amount}${suffix}`);
    seconds %= size;
  }
  return result.join('') || '0s';
}
