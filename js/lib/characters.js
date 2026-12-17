// Flat cartoon characters used in the diagrams and on the map.
// kinds: attacker, student, server, database, service, email
// moods: happy, sly, worried, shocked, calm

const COLORS = {
  attacker: '#FF5D6C', student: '#2DD4E8', server: '#A78BFA',
  database: '#FBBF24', service: '#FBBF24', email: '#A8AED6', safe: '#4ADE80',
};

function face(cx, cy, mood, s = 1) {
  const eyeY = cy - 4 * s;
  const eyes = mood === 'sly'
    ? `<path d="M${cx - 15 * s} ${eyeY} q6 -5 12 0 M${cx + 3 * s} ${eyeY} q6 -5 12 0" stroke="#161A2E" stroke-width="${3.2 * s}" fill="none" stroke-linecap="round"/>`
    : mood === 'shocked'
      ? `<circle cx="${cx - 9 * s}" cy="${eyeY}" r="${5 * s}" fill="#161A2E"/><circle cx="${cx + 9 * s}" cy="${eyeY}" r="${5 * s}" fill="#161A2E"/><circle cx="${cx - 7.5 * s}" cy="${eyeY - 1.5 * s}" r="${1.6 * s}" fill="#fff"/><circle cx="${cx + 10.5 * s}" cy="${eyeY - 1.5 * s}" r="${1.6 * s}" fill="#fff"/>`
      : `<circle cx="${cx - 9 * s}" cy="${eyeY}" r="${3.6 * s}" fill="#161A2E"/><circle cx="${cx + 9 * s}" cy="${eyeY}" r="${3.6 * s}" fill="#161A2E"/>`;
  const my = cy + 9 * s;
  const mouth = {
    happy: `<path d="M${cx - 9 * s} ${my - 2 * s} q9 ${9 * s} 18 0" stroke="#161A2E" stroke-width="${3 * s}" fill="none" stroke-linecap="round"/>`,
    sly: `<path d="M${cx - 9 * s} ${my} q12 ${5 * s} 18 -${4 * s}" stroke="#161A2E" stroke-width="${3 * s}" fill="none" stroke-linecap="round"/>`,
    worried: `<path d="M${cx - 8 * s} ${my + 3 * s} q8 -${7 * s} 16 0" stroke="#161A2E" stroke-width="${3 * s}" fill="none" stroke-linecap="round"/>`,
    shocked: `<ellipse cx="${cx}" cy="${my + 2 * s}" rx="${5 * s}" ry="${6 * s}" fill="#161A2E"/>`,
    calm: `<path d="M${cx - 7 * s} ${my} h${14 * s}" stroke="#161A2E" stroke-width="${3 * s}" stroke-linecap="round"/>`,
  }[mood] || '';
  return eyes + mouth;
}

export function character(kind, mood = 'happy', { size = 96, label = '' } = {}) {
  const c = COLORS[kind] || '#ccc';
  let body;
  switch (kind) {
    case 'attacker':
      body = `
        <path d="M14 92 q0 -52 36 -58 q36 6 36 58 z" fill="${c}"/>
        <circle cx="50" cy="44" r="27" fill="${c}"/>
        <path d="M24 44 a26 26 0 0 1 52 0 v4 h-52 z" fill="#C93A4B"/>
        <rect x="26" y="34" width="48" height="14" rx="7" fill="#161A2E" opacity=".9"/>
        ${mood === 'sly'
          ? '<path d="M33 42 q5 -4 10 0 M57 42 q5 -4 10 0" stroke="#FFD1D6" stroke-width="3" fill="none" stroke-linecap="round"/>'
          : '<circle cx="38" cy="41" r="3.4" fill="#FFD1D6"/><circle cx="62" cy="41" r="3.4" fill="#FFD1D6"/>'}
        <path d="M40 60 q10 ${mood === 'worried' ? -5 : 6} 20 0" stroke="#161A2E" stroke-width="3" fill="none" stroke-linecap="round"/>`;
      break;
    case 'student':
      body = `
        <path d="M18 96 q0 -40 32 -42 q32 2 32 42 z" fill="#1E8FA0"/>
        <circle cx="50" cy="42" r="26" fill="${c}"/>
        <path d="M25 36 q6 -22 27 -20 q20 0 24 18 q-14 -8 -30 -4 z" fill="#14606B"/>
        ${face(50, 46, mood, 0.9)}`;
      break;
    case 'server':
      body = `
        <rect x="20" y="10" width="60" height="84" rx="12" fill="${c}"/>
        <rect x="28" y="66" width="44" height="7" rx="3.5" fill="#161A2E" opacity=".35"/>
        <rect x="28" y="78" width="44" height="7" rx="3.5" fill="#161A2E" opacity=".35"/>
        <circle cx="66" cy="69.5" r="2.5" fill="#4ADE80"/><circle cx="66" cy="81.5" r="2.5" fill="#4ADE80"/>
        ${face(50, 36, mood, 1)}`;
      break;
    case 'database':
    case 'service':
      body = kind === 'database' ? `
        <path d="M16 22 v58 a34 11 0 0 0 68 0 v-58 z" fill="${c}"/>
        <ellipse cx="50" cy="22" rx="34" ry="11" fill="#FDE68A"/>
        <path d="M16 70 a34 11 0 0 0 68 0" stroke="#161A2E" stroke-opacity=".25" stroke-width="3" fill="none"/>
        ${face(50, 48, mood, 1)}` : `
        <rect x="14" y="20" width="72" height="66" rx="10" fill="${c}"/>
        <rect x="14" y="20" width="72" height="14" rx="7" fill="#FDE68A"/>
        ${face(50, 56, mood, 0.9)}`;
      break;
    case 'email':
      body = `
        <rect x="12" y="24" width="76" height="56" rx="8" fill="${c}"/>
        <path d="M14 28 l36 28 l36 -28" stroke="#161A2E" stroke-opacity=".4" stroke-width="3" fill="none"/>
        ${face(50, 66, mood, 0.7)}`;
      break;
    default:
      body = `<circle cx="50" cy="50" r="40" fill="${c}"/>${face(50, 50, mood)}`;
  }
  return `<svg class="char" viewBox="0 0 100 100" width="${size}" height="${size}" role="img" aria-label="${label || kind}">${body}</svg>`;
}
