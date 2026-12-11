// A row of checkboxes that remembers the order they were ticked in, for settings where the order
// is an order of preference. Ticked boxes are shown first, in that order.

/**
 * @param {HTMLElement} container  Element to fill; its id prefixes the checkbox ids.
 * @param {[string, string][]} choices  Every [value, label] that can be ticked.
 * @param {string[]} initial  Values ticked to begin with, most preferred first.
 * @param {(value: string[]) => void} onChange  Called with the new order after each change.
 */
export function orderedList(container, choices, initial, onChange) {
  let value = initial.filter((item) => choices.some(([choice]) => choice === item))

  function render(focusOn) {
    const ticked = value.map((item) => choices.find(([choice]) => choice === item))
    const unticked = choices.filter(([choice]) => !value.includes(choice))

    container.replaceChildren(
      ...[...ticked, ...unticked].map(([choice, label]) => {
        const id = `${container.id}-${choice}`

        const input = document.createElement('input')
        input.type = 'checkbox'
        input.className = 'custom-control-input'
        input.id = id
        input.checked = value.includes(choice)
        input.addEventListener('change', () => {
          value = input.checked ? [...value, choice] : value.filter((item) => item !== choice)
          render(id)
          onChange([...value])
        })

        const text = document.createElement('label')
        text.className = 'custom-control-label'
        text.htmlFor = id
        text.textContent = label

        const wrapper = document.createElement('div')
        wrapper.className = 'custom-control custom-checkbox custom-control-inline'
        wrapper.append(input, text)
        return wrapper
      })
    )
    // Redrawing replaced the box that was just clicked, so put the keyboard focus back on it.
    if (focusOn) document.getElementById(focusOn)?.focus()
  }

  render()
}
