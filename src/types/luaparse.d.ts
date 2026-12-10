declare module 'luaparse' {
  const luaparse: {
    parse(code: string, options?: Record<string, unknown>): unknown;
  };
  export default luaparse;
}
