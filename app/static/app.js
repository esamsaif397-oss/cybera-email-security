document.addEventListener('DOMContentLoaded', () => {
    const navToggle = document.querySelector('[data-nav-toggle]');
    const navLinks = document.querySelector('[data-nav-links]');
    if (navToggle && navLinks) {
        navToggle.addEventListener('click', () => navLinks.classList.toggle('open'));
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

    document.querySelectorAll('form[data-confirm]').forEach((form) => {
        form.addEventListener('submit', (event) => {
            if (!window.confirm(form.dataset.confirm)) {
                event.preventDefault();
            }
        });
    });
});
