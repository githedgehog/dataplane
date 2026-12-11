// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! TCP options collection type.

use crate::tcp::option::{TcpOption, TcpOptionParseError, TcpOtherOption};

/// TCP header options.
///
/// Wraps [`etherparse::TcpOptions`] and provides an iterator over typed
/// [`TcpOption`] elements.
///
// TODO: implement Parse/DeParse for standalone options parsing/serialization
// TODO: add mutation API (add/remove/modify individual options)
// TODO: add construction from a list of TcpOption values
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpOptions(pub(in crate::tcp) etherparse::TcpOptions);

impl TcpOptions {
    /// Maximum number of bytes that can be stored in TCP options.
    pub const MAX_LEN: usize = 40;

    /// Returns the options as a byte slice, or `None` if empty.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if self.0.is_empty() {
            return None;
        }
        Some(self.0.as_slice())
    }

    /// Returns true if there are no options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of bytes in the options.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterate over the individual [`TcpOption`] elements.
    #[must_use]
    pub fn iter(&self) -> TcpOptionIter<'_> {
        TcpOptionIter {
            inner: self.0.elements_iter(),
        }
    }
}

/// Iterator over the [`TcpOption`] elements in a [`TcpOptions`].
pub struct TcpOptionIter<'a> {
    pub(in crate::tcp) inner: etherparse::TcpOptionsIterator<'a>,
}

impl Iterator for TcpOptionIter<'_> {
    type Item = Result<TcpOption, TcpOptionParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.inner.rest();
        Some(match self.inner.next()? {
            Ok(ref element) => TcpOption::from_etherparse(element),
            // etherparse stops at an option it does not know about.
            // So, handle the option ourselves as a `TcpOtherOption` and resume after it.
            Err(etherparse::TcpOptionReadError::UnknownId(_)) => {
                TcpOtherOption::parse(rest).map(|(option, len)| {
                    self.inner = etherparse::TcpOptionsIterator::from_slice(&rest[len..]);
                    TcpOption::Other(option)
                })
            }
            Err(ref e) => Err(TcpOptionParseError::from_etherparse_read(e)),
        })
    }
}

impl<'a> IntoIterator for &'a TcpOptions {
    type Item = Result<TcpOption, TcpOptionParseError>;
    type IntoIter = TcpOptionIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(any(test, feature = "bolero"))]
mod contract {
    use super::TcpOptions;
    use crate::tcp::option::TcpOption;
    use bolero::{Driver, TypeGenerator};

    impl TypeGenerator for TcpOptions {
        fn generate<D: Driver>(u: &mut D) -> Option<Self> {
            let num_options = u.produce::<u8>()? % 11;
            let mut bytes = arrayvec::ArrayVec::<u8, { TcpOptions::MAX_LEN }>::new();

            for _ in 0..num_options {
                let option: TcpOption = u.produce()?;
                if bytes.remaining_capacity() >= option.wire_size() {
                    option.write(&mut bytes).unwrap_or_else(|_| unreachable!());
                }
            }

            // At most MAX_LEN bytes, so this cannot fail.
            let inner =
                etherparse::TcpOptions::try_from_slice(&bytes).unwrap_or_else(|_| unreachable!());
            Some(TcpOptions(inner))
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn empty_options() {
        let opts = TcpOptions(etherparse::TcpOptions::new());
        assert!(opts.is_empty());
        assert_eq!(opts.len(), 0);
        assert_eq!(opts.as_bytes(), None);
        assert_eq!(opts.iter().count(), 0);
    }

    #[test]
    fn options_len_consistency() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            if opts.is_empty() {
                assert_eq!(opts.len(), 0);
                assert_eq!(opts.as_bytes(), None);
            } else {
                assert!(!opts.is_empty());
                assert!(opts.len() <= TcpOptions::MAX_LEN);
                // TCP options are 32-bit aligned
                assert_eq!(opts.len() % 4, 0);
                let bytes = opts.as_bytes().unwrap_or_else(|| unreachable!());
                assert_eq!(bytes.len(), opts.len());
            }
        });
    }

    // Writing back the options we read gives the same bytes, including options of unknown kind
    #[test]
    fn options_iter_round_trip() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            let mut bytes = arrayvec::ArrayVec::<u8, { TcpOptions::MAX_LEN }>::new();
            for result in opts {
                let option = result.unwrap_or_else(|e| unreachable!("{e}"));
                option.write(&mut bytes).unwrap_or_else(|_| unreachable!());
            }
            let back = etherparse::TcpOptions::try_from_slice(&bytes).unwrap();
            assert_eq!(back.as_slice(), opts.0.as_slice());
        });
    }

    // Options after an unknown kind are read and parsed successfully if recognizable
    #[test]
    fn options_iter_past_unknown_kind() {
        // option 30 is not known to etherparse. 2 is MSS and 0x05 0xb4 is 1460
        let bytes = [30, 4, 0xab, 0xcd, 2, 4, 0x05, 0xb4];
        let opts = TcpOptions(etherparse::TcpOptions::try_from_slice(&bytes).unwrap());
        let options: Vec<_> = opts.iter().map(Result::unwrap).collect();
        assert_eq!(
            options,
            [
                TcpOption::Other(TcpOtherOption::new(30, &[0xab, 0xcd]).unwrap()),
                TcpOption::Mss(crate::tcp::TcpMss::new(1460).unwrap()),
            ]
        );
    }

    #[test]
    fn options_into_iter() {
        bolero::check!().with_type().for_each(|opts: &TcpOptions| {
            let count_iter = opts.iter().count();
            let count_into = opts.into_iter().count();
            assert_eq!(count_iter, count_into);
        });
    }
}
