/* 视差：背景随指针轻微错动，纵深才会"活"过来。
   背景一变，上层所有毛玻璃都要重算模糊，所以限到约 15fps；
   柔光模式与 prefers-reduced-motion 下关闭。 */
{
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isCalm = () => document.body.dataset.calm === 'true';
  const LAYERS = [
    ['.scene', 10],
    ['.mist', 26],
  ];
  const layers = LAYERS
    .map(([sel, depth]) => [document.querySelector(sel), depth])
    .filter(([el]) => el);
  let px = 0;
  let py = 0;
  let tx = 0;
  let ty = 0;
  let timer = 0;

  const reset = () => {
    for (const [el] of layers) el.style.translate = '';
    px = 0; py = 0; tx = 0; ty = 0;
  };
  const step = () => {
    timer = 0;
    px += (tx - px) * 0.2;
    py += (ty - py) * 0.2;
    for (const [el, depth] of layers) {
      el.style.translate = `${(-px * depth).toFixed(2)}px ${(-py * depth).toFixed(2)}px`;
    }
    if (Math.abs(tx - px) > 0.004 || Math.abs(ty - py) > 0.004) timer = setTimeout(step, 66);
  };

  window.addEventListener('pointermove', (e) => {
    if (reducedMotion || isCalm()) return;
    tx = (e.clientX / window.innerWidth - 0.5) * 2;
    ty = (e.clientY / window.innerHeight - 0.5) * 2;
    if (!timer) timer = setTimeout(step, 66);
  }, { passive: true });

  new MutationObserver(() => {
    if (isCalm() || reducedMotion) {
      clearTimeout(timer);
      timer = 0;
      reset();
    }
  }).observe(document.body, { attributes: true, attributeFilter: ['data-calm'] });
}
