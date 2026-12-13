export type Choice = 'auto' | 'light' | 'dark';

/** Light or dark, remembered in this browser. "auto" follows the computer. app.html applies it before the first paint. */
class Theme {
	choice = $state<Choice>('auto');

	/** Takes over what app.html applied. */
	restore() {
		this.choice = (document.documentElement.dataset.theme as Choice | undefined) ?? 'auto';
	}

	choose(choice: Choice) {
		if (choice === 'auto') delete document.documentElement.dataset.theme;
		else document.documentElement.dataset.theme = choice;
		try {
			localStorage.setItem('theme', choice);
		} catch {
			// Storage is blocked, so it only lasts until the page is reloaded.
		}
		this.choice = choice;
	}
}

export const theme = new Theme();
