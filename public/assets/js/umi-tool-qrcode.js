// the page of QR codes

// size of a module beside its slider, the same in all tabs
const sliders = document.querySelectorAll('.umi-qr-mod');
sliders.forEach((slider) => slider.addEventListener('input', () => sliders.forEach((s) => {
  s.value = slider.value;
  s.closest('form').querySelector('output').textContent = slider.value;
})));

// a network without encryption has no password
(function() {
  const encryption = document.getElementById('encryption');
  const password = document.getElementById('wifi_password');
  const toggle = () => {
    password.disabled = encryption.value === 'nopass';
    password.closest('.row').querySelector('label sup').classList.toggle('d-none', password.disabled);
  };
  encryption.addEventListener('change', toggle);
  toggle();
})();
