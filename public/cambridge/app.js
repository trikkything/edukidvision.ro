(function () {
  var CAMBRIDGE_URL = 'https://www.cambridgeone.org/login';

  var standalone =
    window.matchMedia('(display-mode: standalone)').matches ||
    window.navigator.standalone === true;

  var ua = navigator.userAgent;
  var isIOS = /iPad|iPhone|iPod/.test(ua) || (ua.indexOf('Mac') > -1 && 'ontouchend' in document);
  var isAndroid = /Android/.test(ua);
  var intro = document.getElementById('intro');

  if (standalone) {
    // Deschisă de pe ecranul principal: mergem direct la Cambridge One.
    intro.textContent = 'Se deschide Cambridge One…';
    setTimeout(function () { window.location.href = CAMBRIDGE_URL; }, 300);
    window.addEventListener('pageshow', function (e) {
      if (e.persisted) intro.textContent = 'Apasă mai jos pentru a deschide din nou Cambridge One.';
    });
  } else {
    document.getElementById('install').hidden = false;
    if (isIOS) document.getElementById('ios-steps').hidden = false;
    else if (isAndroid) document.getElementById('android-steps').hidden = false;
    else document.getElementById('desktop-steps').hidden = false;
  }

  // Android / Chrome: buton „Instalează aplicația” într-un singur pas.
  var deferredPrompt = null;
  var installBtn = document.getElementById('install-btn');
  window.addEventListener('beforeinstallprompt', function (e) {
    e.preventDefault();
    deferredPrompt = e;
    installBtn.hidden = false;
  });
  installBtn.addEventListener('click', function () {
    if (!deferredPrompt) return;
    deferredPrompt.prompt();
    deferredPrompt.userChoice.finally(function () {
      deferredPrompt = null;
      installBtn.hidden = true;
    });
  });
  window.addEventListener('appinstalled', function () { installBtn.hidden = true; });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/cambridge/sw.js', { scope: '/cambridge/' }).catch(function () {});
  }
})();
