// Use the verified app allowance only. This public catalog has no user session.
export function appNotice(book, id) {
  if (!id || !book) return null;
  if (book.resources?.some(r => r.appId === id)) return "Usage billed separately";
  const offer = book.offers.find(o => o.appId === id);
  if (!offer) return null;
  if (offer.scope === "lagoon") return "In-app purchases";
  if (offer.scope === "pearl" && Number.isSafeInteger(offer.free) && offer.free > 0) {
    return offer.free + (offer.free === 1 ? " free Pearl" : " free Pearls") + " · extras paid";
  }
  return offer.trial ? offer.trial + "-day trial" : "Paid license";
}
