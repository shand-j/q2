export function resolve(specifier, context, nextResolve) {
  if (specifier === "railway/iac") {
    return {
      url: new URL("./iac-shim.mjs", import.meta.url).href,
      shortCircuit: true,
    };
  }
  return nextResolve(specifier, context);
}
