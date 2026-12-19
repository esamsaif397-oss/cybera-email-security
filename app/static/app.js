document.addEventListener('DOMContentLoaded', () => {
    const navToggle = document.querySelector('[data-nav-toggle]');
    const navLinks = document.querySelector('[data-nav-links]');
    if (navToggle && navLinks) {
        const setNavOpen = (open) => {
            navLinks.classList.toggle('open', open);
            navToggle.setAttribute('aria-expanded', String(open));
        };
        navToggle.addEventListener('click', () => setNavOpen(!navLinks.classList.contains('open')));
        document.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') setNavOpen(false);
        });
    }

    const modeInputs = document.querySelectorAll('input[name="input_mode"]');
    const panels = document.querySelectorAll('[data-mode-panel]');
    const updateMode = () => {
        const selected = document.querySelector('input[name="input_mode"]:checked');
        if (!selected) return;
        panels.forEach((panel) => {
            panel.hidden = panel.dataset.modePanel !== selected.value;
        });
    };
    modeInputs.forEach((input) => input.addEventListener('change', updateMode));
    updateMode();

    document.querySelectorAll('form[data-loading-form]').forEach((form) => {
        form.addEventListener('submit', () => {
            const button = form.querySelector('button[type="submit"]');
            if (button) {
                button.disabled = true;
                button.textContent = 'جارٍ الفحص...';
            }
        });
    });

    document.querySelectorAll('form[data-confirm]').forEach((form) => {
        form.addEventListener('submit', (event) => {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });
});
