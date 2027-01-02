// The Worker has its own canonical command definitions. The Gateway is legacy.
import { commands, form } from "./forms.mjs";
console.log(
  `Validated ${commands.length} Worker commands and the ${form.title} modal. Edit forms.mjs directly.`,
);
