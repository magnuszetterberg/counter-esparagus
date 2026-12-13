const MAX_REASONS = 20;

/** Why parts of a report were left out, so whoever writes a worker can find the mistake. */
export class Ignored {
	#reasons = new Map<string, number>();

	add(reason: string, count = 1) {
		if (this.#reasons.has(reason) || this.#reasons.size < MAX_REASONS)
			this.#reasons.set(reason, (this.#reasons.get(reason) ?? 0) + count);
	}

	list = () => [...this.#reasons].map(([reason, count]) => ({ reason, count }));
}
