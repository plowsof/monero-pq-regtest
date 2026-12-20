//! FCMP++ on Helios-383 and Selene-383: the upstream test (tests.rs) with the output curve Helios-383 and the tree
//! over Selene-383 and Helios-383, plus the size of each proof as serialized.
#![allow(non_snake_case)]
use rand_core::OsRng;

use generic_array::typenum::U;

use multiexp::multiexp_vartime;
use ciphersuite::Ciphersuite;
use helioselene383::{Selene383, Helios383};
use ec_divisors::ScalarDecomposition;

use crate::{*, tree::hash_grow};

struct OcParams;
impl DiscreteLogParameter for OcParams {
  #[allow(clippy::as_conversions)]
  type ScalarBits = U<{ <<Helios383 as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

struct Selene383Params;
impl DiscreteLogParameter for Selene383Params {
  #[allow(clippy::as_conversions)]
  type ScalarBits = U<{ <<Selene383 as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

struct Helios383Params;
impl DiscreteLogParameter for Helios383Params {
  #[allow(clippy::as_conversions)]
  type ScalarBits = U<{ <<Helios383 as Ciphersuite>::F as PrimeField>::NUM_BITS as usize }>;
}

#[derive(Clone)]
struct Curves383;
impl FcmpCurves for Curves383 {
  type OC = Helios383;
  type OcParameters = OcParams;
  type C1 = Selene383;
  type C1Parameters = Selene383Params;
  type C2 = Helios383;
  type C2Parameters = Helios383Params;
}

#[allow(clippy::type_complexity)]
fn random_params(
  input_limit: usize,
) -> (
  <Helios383 as Ciphersuite>::G,
  <Helios383 as Ciphersuite>::G,
  <Helios383 as Ciphersuite>::G,
  <Helios383 as Ciphersuite>::G,
  FcmpParams<Curves383>,
) {
  let G = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  let T = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  let U = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  let V = <Helios383 as Ciphersuite>::G::random(&mut OsRng);

  let params = FcmpParams::<Curves383>::new(
    generalized_bulletproofs::tests::insecure_test_generators::<_, Selene383>(
      &mut OsRng,
      4 * (input_limit * 256),
    )
    .unwrap(),
    generalized_bulletproofs::tests::insecure_test_generators::<_, Helios383>(
      &mut OsRng,
      4 * (input_limit * 128),
    )
    .unwrap(),
    // Hash init generators
    <Selene383 as Ciphersuite>::G::random(&mut OsRng),
    <Helios383 as Ciphersuite>::G::random(&mut OsRng),
    // G, T, U, V
    G,
    T,
    U,
    V,
  );

  (G, T, U, V, params)
}

fn random_output() -> Output<<Helios383 as Ciphersuite>::G> {
  let O = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  let I = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  let C = <Helios383 as Ciphersuite>::G::random(&mut OsRng);
  Output::new(O, I, C).unwrap()
}

fn random_path(
  params: &FcmpParams<Curves383>,
  layers: usize,
) -> (Path<Curves383>, TreeRoot<Selene383, Helios383>) {
  assert!(layers >= 1);

  let mut leaves = vec![];
  while leaves.len() < LAYER_ONE_LEN {
    leaves.push(random_output());
  }

  let output =
    leaves[usize::try_from(OsRng.next_u64() % u64::try_from(leaves.len()).unwrap()).unwrap()];

  let mut selene_hash = Some({
    let mut multiexp = vec![];
    for (scalar, point) in leaves
      .iter()
      .flat_map(|output| {
        let O = <Helios383 as Ciphersuite>::G::to_xy(output.O).unwrap();
        let I = <Helios383 as Ciphersuite>::G::to_xy(output.I).unwrap();
        let C = <Helios383 as Ciphersuite>::G::to_xy(output.C).unwrap();
        [O.0, O.1, I.0, I.1, C.0, C.1]
      })
      .zip(params.curve_1_generators.g_bold_slice())
    {
      multiexp.push((scalar, *point));
    }
    params.curve_1_hash_init + multiexp_vartime(&multiexp)
  });
  let mut helios_hash = None;

  let mut curve_2_layers = vec![];
  let mut curve_1_layers = vec![];
  loop {
    if layers == 1 {
      break;
    }

    let mut curve_2_layer = vec![];
    while curve_2_layer.len() < LAYER_TWO_LEN {
      curve_2_layer.push(<Selene383 as Ciphersuite>::G::random(&mut OsRng));
    }
    let layer_len = curve_2_layer.len();
    curve_2_layer[usize::try_from(OsRng.next_u64()).unwrap() % layer_len] =
      selene_hash.take().unwrap();
    let curve_2_layer = curve_2_layer
      .into_iter()
      .map(|point| <Selene383 as Ciphersuite>::G::to_xy(point).unwrap().0)
      .collect::<Vec<_>>();

    helios_hash = Some({
      let mut multiexp = vec![];
      for (scalar, point) in curve_2_layer.iter().zip(params.curve_2_generators.g_bold_slice()) {
        multiexp.push((*scalar, *point));
      }
      params.curve_2_hash_init + multiexp_vartime(&multiexp)
    });

    curve_2_layers.push(curve_2_layer);

    if (1 + curve_1_layers.len() + curve_2_layers.len()) == layers {
      break;
    }

    let mut curve_1_layer = vec![];
    while curve_1_layer.len() < LAYER_ONE_LEN {
      curve_1_layer.push(<Helios383 as Ciphersuite>::G::random(&mut OsRng));
    }
    let layer_len = curve_1_layer.len();
    curve_1_layer[usize::try_from(OsRng.next_u64()).unwrap() % layer_len] =
      helios_hash.take().unwrap();
    let curve_1_layer = curve_1_layer
      .into_iter()
      .map(|point| <Helios383 as Ciphersuite>::G::to_xy(point).unwrap().0)
      .collect::<Vec<_>>();

    selene_hash = Some({
      let mut multiexp = vec![];
      for (scalar, point) in curve_1_layer.iter().zip(params.curve_1_generators.g_bold_slice()) {
        multiexp.push((*scalar, *point));
      }
      params.curve_1_hash_init + multiexp_vartime(&multiexp)
    });

    curve_1_layers.push(curve_1_layer);

    if (1 + curve_1_layers.len() + curve_2_layers.len()) == layers {
      break;
    }
  }

  let root = if let Some(selene_hash) = selene_hash {
    TreeRoot::<Selene383, Helios383>::C1(selene_hash)
  } else {
    TreeRoot::<Selene383, Helios383>::C2(helios_hash.unwrap())
  };

  (Path { output, leaves, curve_2_layers, curve_1_layers }, root)
}

fn random_paths(
  params: &FcmpParams<Curves383>,
  layers: usize,
  paths: usize,
) -> (Vec<Path<Curves383>>, TreeRoot<Selene383, Helios383>) {
  assert!(paths >= 1);
  assert!(paths <= LAYER_ONE_LEN.min(LAYER_TWO_LEN));

  let mut res = vec![];
  for _ in 0 .. paths {
    let (path, _root) = random_path(params, layers);
    res.push(path);
  }

  // Pop each path's top layer
  // Then push a new top layer which is unified for all paths
  // 1st layer has a C1 root (so the top layer is the leaves)
  // 2nd layer has a C2 root (so the top layer is C1)
  // 3rd layer has a C1 root (so the top layer is C2)
  let root = if layers == 1 {
    let mut outputs = vec![];
    for path in &res {
      outputs.push(path.output);
    }
    while outputs.len() < LAYER_ONE_LEN {
      outputs.push(random_output());
    }
    let mut shuffled_outputs = vec![];
    while !outputs.is_empty() {
      let i = usize::try_from(OsRng.next_u64() % u64::try_from(outputs.len()).unwrap()).unwrap();
      shuffled_outputs.push(outputs.swap_remove(i));
    }

    for path in &mut res {
      path.leaves = shuffled_outputs.clone();
    }

    let mut new_leaves_layer = vec![];
    for output in shuffled_outputs {
      let O = <Helios383 as Ciphersuite>::G::to_xy(output.O).unwrap();
      let I = <Helios383 as Ciphersuite>::G::to_xy(output.I).unwrap();
      let C = <Helios383 as Ciphersuite>::G::to_xy(output.C).unwrap();
      new_leaves_layer.extend(&[O.0, O.1, I.0, I.1, C.0, C.1]);
    }

    TreeRoot::C1(
      hash_grow(
        &params.curve_1_generators,
        params.curve_1_hash_init,
        0,
        <Selene383 as Ciphersuite>::F::ZERO,
        &new_leaves_layer,
      )
      .unwrap(),
    )
  } else if (layers % 2) == 0 {
    let mut branch = vec![];
    for path in &res {
      branch.push(
        <Selene383 as Ciphersuite>::G::to_xy(if let Some(branch) = path.curve_1_layers.last() {
          hash_grow(
            &params.curve_1_generators,
            params.curve_1_hash_init,
            0,
            <Selene383 as Ciphersuite>::F::ZERO,
            branch,
          )
          .unwrap()
        } else {
          let mut leaves_layer = vec![];
          for output in &path.leaves {
            let O = <Helios383 as Ciphersuite>::G::to_xy(output.O).unwrap();
            let I = <Helios383 as Ciphersuite>::G::to_xy(output.I).unwrap();
            let C = <Helios383 as Ciphersuite>::G::to_xy(output.C).unwrap();
            leaves_layer.extend(&[O.0, O.1, I.0, I.1, C.0, C.1]);
          }

          hash_grow(
            &params.curve_1_generators,
            params.curve_1_hash_init,
            0,
            <Selene383 as Ciphersuite>::F::ZERO,
            &leaves_layer,
          )
          .unwrap()
        })
        .unwrap()
        .0,
      );
    }
    while branch.len() < LAYER_TWO_LEN {
      branch.push(<Helios383 as Ciphersuite>::F::random(&mut OsRng));
    }
    let mut shuffled_branch = vec![];
    while !branch.is_empty() {
      let i = usize::try_from(OsRng.next_u64() % u64::try_from(branch.len()).unwrap()).unwrap();
      shuffled_branch.push(branch.swap_remove(i));
    }

    for path in &mut res {
      *path.curve_2_layers.last_mut().unwrap() = shuffled_branch.clone();
    }

    TreeRoot::C2(
      hash_grow(
        &params.curve_2_generators,
        params.curve_2_hash_init,
        0,
        <Helios383 as Ciphersuite>::F::ZERO,
        &shuffled_branch,
      )
      .unwrap(),
    )
  } else {
    let mut branch = vec![];
    for path in &res {
      branch.push(
        <Helios383 as Ciphersuite>::G::to_xy({
          let branch = path.curve_2_layers.last().unwrap();
          hash_grow(
            &params.curve_2_generators,
            params.curve_2_hash_init,
            0,
            <Helios383 as Ciphersuite>::F::ZERO,
            branch,
          )
          .unwrap()
        })
        .unwrap()
        .0,
      );
    }
    while branch.len() < LAYER_ONE_LEN {
      branch.push(<Selene383 as Ciphersuite>::F::random(&mut OsRng));
    }
    let mut shuffled_branch = vec![];
    while !branch.is_empty() {
      let i = usize::try_from(OsRng.next_u64() % u64::try_from(branch.len()).unwrap()).unwrap();
      shuffled_branch.push(branch.swap_remove(i));
    }

    for path in &mut res {
      *path.curve_1_layers.last_mut().unwrap() = shuffled_branch.clone();
    }

    TreeRoot::C1(
      hash_grow(
        &params.curve_1_generators,
        params.curve_1_hash_init,
        0,
        <Selene383 as Ciphersuite>::F::ZERO,
        &shuffled_branch,
      )
      .unwrap(),
    )
  };

  // Verify each of these paths are valid
  for path in &res {
    assert!(path.leaves.iter().any(|output| output == &path.output));

    let mut leaves_layer = vec![];
    for output in &path.leaves {
      let O = <Helios383 as Ciphersuite>::G::to_xy(output.O).unwrap();
      let I = <Helios383 as Ciphersuite>::G::to_xy(output.I).unwrap();
      let C = <Helios383 as Ciphersuite>::G::to_xy(output.C).unwrap();
      leaves_layer.extend(&[O.0, O.1, I.0, I.1, C.0, C.1]);
    }

    let mut c1_hash = Some(
      <Selene383 as Ciphersuite>::G::to_xy(
        hash_grow(
          &params.curve_1_generators,
          params.curve_1_hash_init,
          0,
          <Selene383 as Ciphersuite>::F::ZERO,
          &leaves_layer,
        )
        .unwrap(),
      )
      .unwrap()
      .0,
    );
    let mut c2_hash = None;

    let mut c1s = path.curve_1_layers.iter();
    let mut c2s = path.curve_2_layers.iter();
    loop {
      if let Some(layer) = c2s.next() {
        assert!(layer.iter().any(|leaf| leaf == &c1_hash.unwrap()));
        c1_hash = None;
        c2_hash = Some(
          <Helios383 as Ciphersuite>::G::to_xy(
            hash_grow(
              &params.curve_2_generators,
              params.curve_2_hash_init,
              0,
              <Helios383 as Ciphersuite>::F::ZERO,
              layer,
            )
            .unwrap(),
          )
          .unwrap()
          .0,
        );
      } else {
        assert!(c1s.next().is_none());
      }

      if let Some(layer) = c1s.next() {
        assert!(layer.iter().any(|leaf| leaf == &c2_hash.unwrap()));
        c2_hash = None;
        c1_hash = Some(
          <Selene383 as Ciphersuite>::G::to_xy(
            hash_grow(
              &params.curve_1_generators,
              params.curve_1_hash_init,
              0,
              <Selene383 as Ciphersuite>::F::ZERO,
              layer,
            )
            .unwrap(),
          )
          .unwrap()
          .0,
        );
      } else {
        assert!(c2s.next().is_none());
        break;
      }
    }
    match root {
      TreeRoot::C1(root) => {
        assert_eq!(<Selene383 as Ciphersuite>::G::to_xy(root).unwrap().0, c1_hash.unwrap());
      }
      TreeRoot::C2(root) => {
        assert_eq!(<Helios383 as Ciphersuite>::G::to_xy(root).unwrap().0, c2_hash.unwrap());
      }
    }
  }

  (res, root)
}

fn random_output_blinds(
  G: <Helios383 as Ciphersuite>::G,
  T: <Helios383 as Ciphersuite>::G,
  U: <Helios383 as Ciphersuite>::G,
  V: <Helios383 as Ciphersuite>::G,
) -> OutputBlinds<<Helios383 as Ciphersuite>::G> {
  let output_blinds_start = std::time::Instant::now();
  let res = OutputBlinds::new(
    OBlind::new(
      T,
      ScalarDecomposition::new(<Helios383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ),
    IBlind::new(
      U,
      V,
      ScalarDecomposition::new(<Helios383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ),
    IBlindBlind::new(
      T,
      ScalarDecomposition::new(<Helios383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ),
    CBlind::new(
      G,
      ScalarDecomposition::new(<Helios383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ),
  );
  let _ = ("Output blinds took {}ms to calculate", output_blinds_start.elapsed().as_millis());
  res
}

fn blind_branches(
  params: &FcmpParams<Curves383>,
  branches: Branches<Curves383>,
  output_blinds: Vec<OutputBlinds<<Helios383 as Ciphersuite>::G>>,
) -> BranchesWithBlinds<Curves383> {
  let branch_blinds_start = std::time::Instant::now();
  let mut branches_1_blinds = vec![];
  for _ in 0 .. branches.necessary_c1_blinds() {
    branches_1_blinds.push(BranchBlind::<<Selene383 as Ciphersuite>::G>::new(
      params.curve_1_generators.h(),
      ScalarDecomposition::new(<Selene383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ));
  }

  let mut branches_2_blinds = vec![];
  for _ in 0 .. branches.necessary_c2_blinds() {
    branches_2_blinds.push(BranchBlind::<<Helios383 as Ciphersuite>::G>::new(
      params.curve_2_generators.h(),
      ScalarDecomposition::new(<Helios383 as Ciphersuite>::F::random(&mut OsRng)).unwrap(),
    ));
  }
  let _ = (
    "{} C1 branch blinds and {} C2 branch blinds took {}ms to calculate",
    branches.necessary_c1_blinds(),
    branches.necessary_c2_blinds(),
    branch_blinds_start.elapsed().as_millis()
  );

  branches.blind(output_blinds, branches_1_blinds, branches_2_blinds).unwrap()
}

#[inline(never)]
fn verify_fn(
  iters: usize,
  batch: usize,
  proof: &Fcmp<Curves383>,
  params: &FcmpParams<Curves383>,
  root: TreeRoot<Selene383, Helios383>,
  layers: usize,
  inputs: &[Input<<Selene383 as Ciphersuite>::F>],
) {
  let mut times = vec![];
  for _ in 0 .. iters {
    let instant = std::time::Instant::now();

    let mut verifier_1 = generalized_bulletproofs::Generators::batch_verifier();
    let mut verifier_2 = generalized_bulletproofs::Generators::batch_verifier();

    for _ in 0 .. batch {
      proof
        .verify(&mut OsRng, &mut verifier_1, &mut verifier_2, params, root, layers, inputs)
        .unwrap();
    }

    assert!(params.curve_1_generators.verify(verifier_1));
    assert!(params.curve_2_generators.verify(verifier_2));

    times.push(instant.elapsed().as_millis());
  }
  times.sort_unstable();
  println!("Median time to verify {batch} proof(s) was {}ms (n={iters})", times[times.len() / 2]);
}


fn prove_and_measure(params: &FcmpParams<Curves383>, G: <Helios383 as Ciphersuite>::G, T: <Helios383 as Ciphersuite>::G,
  U: <Helios383 as Ciphersuite>::G, V: <Helios383 as Ciphersuite>::G, inputs_n: usize, layers: usize) -> usize {
  let (paths, root) = if inputs_n == 1 {
    let (path, root) = random_path(params, layers);
    (vec![path], root)
  } else {
    random_paths(params, layers, inputs_n)
  };
  let mut output_blinds = vec![];
  for _ in 0 .. paths.len() {
    output_blinds.push(random_output_blinds(G, T, U, V));
  }
  let mut inputs = vec![];
  for (path, output_blinds) in paths.iter().zip(&output_blinds) {
    inputs.push(output_blinds.blind(&path.output).unwrap());
  }
  let branches = Branches::new(paths).unwrap();
  let start = std::time::Instant::now();
  let proof = Fcmp::prove(&mut OsRng, params, blind_branches(params, branches, output_blinds)).unwrap();
  let prove_ms = start.elapsed().as_millis();
  let mut bytes = vec![];
  proof.write(&mut bytes).unwrap();
  let start = std::time::Instant::now();
  verify_fn(1, 1, &proof, params, root, layers, &inputs);
  let verify_ms = start.elapsed().as_millis();

  // A proof against another tree must fail
  let (_, other_root) = random_path(params, layers);
  let mut verifier_1 = generalized_bulletproofs::Generators::batch_verifier();
  let mut verifier_2 = generalized_bulletproofs::Generators::batch_verifier();
  let refused = proof.verify(&mut OsRng, &mut verifier_1, &mut verifier_2, params, other_root, layers, &inputs).is_err() ||
    !(params.curve_1_generators.verify(verifier_1) && params.curve_2_generators.verify(verifier_2));
  assert!(refused, "a proof verified against another tree");

  println!(
    "FCMP383 inputs {inputs_n} layers {layers} proof_bytes {} formula {} prove_ms {prove_ms} verify_ms {verify_ms} wrong_root_refused {refused}",
    bytes.len(),
    Fcmp::<Curves383>::proof_size(inputs_n, layers)
  );
  bytes.len()
}

#[test]
fn measure_383() {
  let (G, T, U, V, params) = random_params(2);
  let max_layers: usize = std::env::var("LAYERS").ok().and_then(|v| v.parse().ok()).unwrap_or(7);
  for layers in 1 ..= max_layers {
    prove_and_measure(&params, G, T, U, V, 1, layers);
  }
  prove_and_measure(&params, G, T, U, V, 2, 6);
}
