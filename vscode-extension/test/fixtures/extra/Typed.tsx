type P = { id: number };
export const Del = ({ id }: P) => {
  const go = () => fetch(`/api/items/${id}`, { method: "DELETE" });
  return <button onClick={go}>x</button>;
};
