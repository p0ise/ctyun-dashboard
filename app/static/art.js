// Original landscapes. Their palette identifies the provider, never power state.
const tones = {
  ctyun: ['#b3d8eb', '#ffe6c4', '#fff8dc', '#9dbed3', '#709ebf', '#416d99', '#214775'],
  ecloud: ['#b4e0dc', '#fff2bf', '#fffbe3', '#93c9bc', '#61afa3', '#287f78', '#14575c'],
  ydpc: ['#c2c1ed', '#ffcbbd', '#fff2d8', '#b8a3d9', '#9685c5', '#655697', '#393574'],
}
function pines(x, y, n, scale) {
  return Array.from({ length: n }, (_, i) => {
    const h = scale * (0.65 + 0.35 * Math.sin(i * 13 + 4))
    return `<path transform="translate(${x + i * scale * 0.27} ${y + Math.cos(i * 0.6) * 3}) scale(${h / 40})" d="M-10 3 -4-10 -8-9 -3-20 -6-19 0-40 6-19 3-20 8-9 4-10 10 3H2V9H-2V3Z"/>`
  }).join('')
}
export function scene(type, uid, hero = false) {
  const [sky, haze, sun, far, mid, near, front] = tones[type]
  const variant = type === 'ydpc' ? 2 : type === 'ecloud' ? 1 : 0
  const x = [354, 146, 303][variant]
  const horizon =
    variant === 0
      ? `<path fill="${far}" d="M0 88 73 68 119 78 174 35 208 62 228 54 286 93 332 80 367 88 433 54 480 75V114H0Z"/>
    <path fill="#f6fbff" opacity=".87" d="M145 58 174 35 208 62 182 51 177 56 168 49Z M410 67 433 54 449 61 432 60 426 64Z"/>
    <path fill="${mid}" d="M0 45 62 70 100 62 113 73 138 72 168 91 195 86 250 100 275 94 312 90 356 96 396 75 420 79 480 46V115H0Z"/>`
      : `<path fill="${far}" d="M0 75 Q67 39 118 72 T235 81 T383 72 Q441 35 480 53V114H0Z"/>
     <path fill="${mid}" d="M0 45 Q60 57 116 85 T248 94 Q311 67 351 82 T480 56V115H0Z"/>`
  const coast = `<path fill="${far}" d="M0 86Q45 67 92 88T182 94L240 98Q278 90 315 97T400 81L480 59V120H0Z"/>
    <path fill="url(#water${uid})" d="M0 100H480V170H0Z"/>
    <path fill="${mid}" d="M0 57 79 71 87 93 165 103 0 116M480 75 422 84 414 94 365 102 480 107Z"/>
    <path fill="${sun}" d="M215 76 215 112 188 112Q207 96 215 76M219 87V112H231Z"/>
    <path fill="${front}" d="M185 114H233L228 119H192Z"/>
    <path stroke="${sun}" opacity=".8" d="M258 105H331M294 110h50m-55 6h35m-23 5h24m-58 9h58M120 124h49m-9 6h29m35-6h21"/>
    <g fill="${near}"><path d="M0 90 79 105 100 118 174 130 0 139M480 73 383 87 369 108 339 112 480 129Z"/>
    <path d="M402 91 405 61H415L418 91Z M402 58 410 51 418 58Z M405 59H415V63H405Z"/></g>
    <path fill="${sun}" d="M408 59H412V62H408Z"/>
    <path fill="${front}" d="M0 103 43 111 52 128 112 133 181 147H0Z M480 104 405 123 392 135 341 145H480Z"/>`
  return `<svg class="scene" aria-hidden="true" viewBox="0 0 480 ${hero ? 340 : 145}" preserveAspectRatio="xMidYMid slice">
    <defs><linearGradient id="sky${uid}" x2="0" y2="1"><stop stop-color="${sky}"/><stop offset="1" stop-color="${haze}"/></linearGradient>
    <linearGradient id="water${uid}" x2="0" y2="1"><stop stop-color="${haze}"/><stop offset="1" stop-color="${mid}"/></linearGradient></defs>
    <rect width="480" height="340" fill="url(#sky${uid})"/>
    <g transform="translate(0 ${hero ? 118 : 0})">
    <g fill="${sun}"><circle cx="${x}" cy="58" r="27"/><circle cx="${x}" cy="58" r="40" opacity=".25"/>
    <path opacity=".75" d="M25 55q19-6 28-4 12-10 25-3 6 2 12 2l35 5M243 36q18-9 29-6 11-7 21-1l30 7M375 65l22-5q14-10 29 0l26 5"/></g>
    <g stroke="${front}" fill="none" stroke-linecap="round" stroke-width="1.4"><path d="M193 42q4 0 6 4 2-4 6-5m8-8q3 0 5 3 2-3 5-4m-1 17q3 0 4 3 1-3 4-4"/></g>
    <g transform="${variant === 1 ? 'translate(480 0)scale(-1 1)' : ''}">
    ${
      variant === 2
        ? coast
        : `${horizon}
    <path fill="url(#water${uid})" d="M0 103H480V245H0z"/>
    <path stroke="${sun}" opacity=".7" d="M312 106h60m-42 5h38m-50 4h35m-20 6h24m-75 7h57M135 109h47m-12 6h28m42-6h23"/>
    <path fill="${near}" d="M0 62Q65 73 116 94T244 107L99 113 0 120M480 76Q403 95 393 105L339 109 480 117Z"/>
    <g fill="${near}">${pines(41, 89, 15, 18)}${pines(398, 103, 10, 19)}</g>
    <g fill="${front}"><path d="M0 90Q58 120 129 119L207 140 315 151Q384 117 429 119L480 95V260H0Z"/>
    ${pines(-10, 115, 9, 43)}${pines(80, 130, 13, 24)}${pines(409, 126, 8, 38)}${pines(455, 115, 5, 65)}</g>`
    }</g></g>
  </svg>`
}
