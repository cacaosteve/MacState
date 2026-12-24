enum AlertMonitor {
    static let script = #"""
(() => {
  const button = document.getElementById('alert-monitor-toggle');
  const status = document.getElementById('alert-monitor-status');
  if (!button || !status) return;
  if (!window.isSecureContext || !('Notification' in window)) {
    status.textContent = 'Desktop notifications are unavailable in this browser or connection.';
    return;
  }
  let running = false;
  let generation = 0;
  let timer = null;
  let fingerprint = null;
  let requestController = null;
  function stop(message) {
    running = false;
    generation += 1;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    if (requestController !== null) requestController.abort();
    requestController = null;
    fingerprint = null;
    button.disabled = false;
    button.textContent = 'Enable notifications';
    status.textContent = message;
  }
  async function poll(current) {
    let controller = null;
    let deadline = null;
    try {
      if (Notification.permission !== 'granted') {
        stop('Notification permission is no longer enabled.');
        return;
      }
      controller = new AbortController();
      requestController = controller;
      deadline = setTimeout(() => controller.abort(), 20000);
      const response = await fetch('/alerts/summary', {
        credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal
      });
      if (!running || current !== generation) return;
      if (response.status === 401 || response.status === 403) {
        stop('Your session has expired. Sign in again to resume monitoring.');
        return;
      }
      if (!response.ok) throw new Error('Alert check failed');
      const summary = await response.json();
      if (!running || current !== generation) return;
      if (!Number.isSafeInteger(summary.count) || summary.count < 0 ||
          typeof summary.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(summary.fingerprint)) {
        throw new Error('Invalid alert summary');
      }
      if (fingerprint !== null && fingerprint !== summary.fingerprint) {
        const note = new Notification('MacState alerts changed', {
          body: `${summary.count} ${summary.count === 1 ? 'device needs' : 'devices need'} attention. Open MacState for details.`
        });
        note.onclick = () => { window.focus(); window.location.assign('/alerts'); };
      }
      fingerprint = summary.fingerprint;
      status.textContent = `Monitoring all fleet alerts. ${summary.count} ${summary.count === 1 ? 'device needs' : 'devices need'} attention.`;
    } catch (_) {
      if (!running || current !== generation) return;
      status.textContent = 'Alert check failed. Retrying in about a minute; changes may be missed while disconnected.';
    } finally {
      if (deadline !== null) clearTimeout(deadline);
      if (requestController === controller) requestController = null;
    }
    if (running && current === generation) timer = setTimeout(() => poll(current), 60000);
  }
  button.disabled = false;
  status.textContent = 'Notifications are off.';
  button.addEventListener('click', async () => {
    if (running) { stop('Notifications are off.'); return; }
    button.disabled = true;
    let permission;
    try {
      permission = Notification.permission === 'granted' ? 'granted' : await Notification.requestPermission();
    } catch (_) { permission = 'denied'; }
    button.disabled = false;
    if (permission !== 'granted') {
      status.textContent = 'Notification permission was not granted.';
      return;
    }
    running = true;
    generation += 1;
    button.textContent = 'Stop notifications';
    status.textContent = 'Checking alerts…';
    poll(generation);
  });
})();
"""#
}
