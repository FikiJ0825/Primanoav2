(() => {
    'use strict';

    const sidebar = document.getElementById('adminSidebar');
    const backdrop = document.getElementById('mobileBackdrop');
    const menuToggle = document.getElementById('menuToggle');
    const sidebarClose = document.getElementById('sidebarClose');

    const setSidebar = (open) => {
        if (!sidebar || !backdrop || !menuToggle) return;
        sidebar.classList.toggle('is-open', open);
        backdrop.classList.toggle('is-visible', open);
        menuToggle.setAttribute('aria-expanded', String(open));
        document.body.classList.toggle('ad-menu-open', open);
    };

    menuToggle?.addEventListener('click', () => {
        setSidebar(!sidebar?.classList.contains('is-open'));
    });
    sidebarClose?.addEventListener('click', () => setSidebar(false));
    backdrop?.addEventListener('click', () => setSidebar(false));
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') setSidebar(false);
    });
    sidebar?.querySelectorAll('.ad-nav-link').forEach((link) => {
        link.addEventListener('click', () => setSidebar(false));
    });

    // Tanggal dan jam lokal perangkat pengguna.
    const dateElement = document.getElementById('liveDate');
    const clockElement = document.getElementById('liveClock');
    const updateClock = () => {
        const now = new Date();
        if (dateElement) {
            dateElement.textContent = new Intl.DateTimeFormat('id-ID', {
                weekday: 'long', day: '2-digit', month: 'long', year: 'numeric'
            }).format(now);
        }
        if (clockElement) {
            const time = new Intl.DateTimeFormat('id-ID', {
                hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
                timeZone: 'Asia/Makassar'
            }).format(now);
            clockElement.textContent = `${time} WITA`;
        }
    };
    updateClock();
    window.setInterval(updateClock, 1000);

    const yearElement = document.getElementById('currentYear');
    if (yearElement) yearElement.textContent = new Date().getFullYear();

    // Animasi angka statistik dari nol ke nilai aktual.
    const counters = document.querySelectorAll('.ad-stat-value[data-count]');
    const animateCounter = (element) => {
        const target = Number(element.dataset.count);
        if (!Number.isFinite(target)) return;
        const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        if (reduceMotion || target === 0) {
            element.textContent = String(target || 0);
            return;
        }
        const duration = 850;
        const startTime = performance.now();
        const frame = (now) => {
            const progress = Math.min((now - startTime) / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3);
            element.textContent = String(Math.round(target * eased));
            if (progress < 1) window.requestAnimationFrame(frame);
        };
        window.requestAnimationFrame(frame);
    };

    // Elemen muncul perlahan ketika masuk ke area layar.
    const revealItems = document.querySelectorAll('.ad-reveal');
    if ('IntersectionObserver' in window) {
        const observer = new IntersectionObserver((entries, currentObserver) => {
            entries.forEach((entry) => {
                if (!entry.isIntersecting) return;
                entry.target.classList.add('is-visible');
                entry.target.querySelectorAll('.ad-stat-value[data-count]').forEach(animateCounter);
                if (entry.target.matches('.ad-stat-card')) animateCounter(entry.target.querySelector('.ad-stat-value[data-count]'));
                currentObserver.unobserve(entry.target);
            });
        }, { threshold: 0.12 });
        revealItems.forEach((item) => observer.observe(item));
    } else {
        revealItems.forEach((item) => item.classList.add('is-visible'));
        counters.forEach(animateCounter);
    }

    // Notifikasi akan menghilang perlahan setelah beberapa detik.
    document.querySelectorAll('.ad-flash-message').forEach((message) => {
        window.setTimeout(() => {
            message.classList.add('ad-message-hide');
            window.setTimeout(() => message.remove(), 350);
        }, 5500);
    });
})();
